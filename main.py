# Copyright (c) Privasys. All rights reserved.
# Licensed under the GNU Affero General Public License v3.0.

"""Privasys Identity Verifier — confidential-computing container app.

Receipt-based identity verification: `verify_identity` issues a signed Identity
Verification Receipt (IVR) of per-field commitments; cheap `prove_*` derivations
return consented, audience-bound, government-certified disclosure tokens. Raw data
stays with the client. See .operations/identity-platform/kyc-enclave-design.md.

HTTP on $PORT (platform-allocated; required, no fallback) with RA-TLS terminated in front.
Configure-then-freeze: the app boots frozen (503) until POST /configure
provisions the CSCA trust anchors.
"""

from __future__ import annotations

import base64
import http.server
import json
import os
import threading
import time
from urllib.parse import urlparse

from verifier import aa, config, crypto, manager, master_list, mrz, receipt, trust_anchors, wia
from verifier.verification import VerificationError, authenticate_and_extract, match_biometric

# ── Process state ────────────────────────────────────────────────────────
_CONFIG_LOCK = threading.Lock()
_CONFIGURED = False
_SIGNING_KEY = crypto.SigningKey.load()


_KEY_LOCK = threading.Lock()
# Whether THIS process has put the signing key's digest in the attested leaf.
# Starts False on every start: the leaf state does not survive a restart.
_KEY_ATTESTED = False
# The gate's self-heal publish runs at most once per this many seconds,
# shared by every request: a burst of signing calls while unattested gets an
# immediate 503 instead of each one calling the manager.
_RETRY_INTERVAL_S = 10.0
_LAST_RETRY = float("-inf")
_clock = time.monotonic


def publish_signing_key_oid() -> bool:
    """Attest the issuer key: publish SHA-256(SPKI) of the signing key at
    config.SIGNING_KEY_OID. Like the anchor and WIA digests it lives only in
    the manager's leaf state, so it is published on /configure AND on every
    restart. Returns False only when the app is clearly OFF the platform
    (manager.on_platform() is False). On the platform without manager
    credentials, or when the manager refuses, it raises, and the key stays
    unable to sign."""
    global _KEY_ATTESTED
    if not manager.available():
        if manager.on_platform():
            raise RuntimeError("on the platform but without manager credentials")
        return False
    with _KEY_LOCK:
        manager.set_attestation_extension(config.SIGNING_KEY_OID, _SIGNING_KEY.spki_sha256())
        _KEY_ATTESTED = True
    return True


def _require_attested_key() -> None:
    """The signing gate (fail closed). On the platform the key signs nothing,
    not even a challenge, until its digest is in the attested leaf. A failed
    publish is retried here, at most once per _RETRY_INTERVAL_S across all
    requests, so a restart whose republish failed recovers without an owner
    re-sending /configure. Open only when the app is clearly off the
    platform, where there is no attestation to bind to."""
    global _LAST_RETRY
    if _KEY_ATTESTED or not manager.on_platform():
        return
    with _KEY_LOCK:
        now = _clock()
        if now - _LAST_RETRY < _RETRY_INTERVAL_S:
            raise crypto.KeyNotAttested("the signing key is not attested yet; try again shortly")
        _LAST_RETRY = now
    try:
        publish_signing_key_oid()
    except Exception as exc:  # noqa: BLE001 — any failure means: do not sign
        print(f"identity-verifier: refusing to sign, signing-key OID not attested: {exc}",
              flush=True)
        raise crypto.KeyNotAttested("the signing key is not attested yet; try again shortly") from exc


_SIGNING_KEY.gate = _require_attested_key

# Rebind challenges already answered, until they expire: each answers one call.
_SPENT_LOCK = threading.Lock()
_SPENT_CHALLENGES: dict[str, int] = {}

_OPEN_PATHS = ("/health", "/version", "/.well-known/jwks.json",
               "/.well-known/jwt-vc-issuer", "/.well-known/privasys-manifest")

# The app's own manifest, baked into the measured image. Served so a client can
# read the tool contract — notably which fields carry platform credentials
# (x-privasys.fill) — over the attested RA-TLS channel rather than trusting the
# control plane's copy of it. Read once at import; absent in a source checkout
# that predates the Dockerfile COPY, in which case the endpoint 404s.
def _load_manifest() -> dict | None:
    try:
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "privasys.json"),
                  encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None


_MANIFEST = _load_manifest()

# Trusted headers the enclave runtime injects after it has verified a relying
# party's disclosure voucher (it strips any client-supplied copy first, so these
# are trustworthy). The Claims header lists the authorised marketplace attribute
# keys; the Jti is the settlement handle we echo into the disclosure for audit.
_VOUCHER_CLAIMS_HEADER = "X-Privasys-Voucher-Claims"
_VOUCHER_JTI_HEADER = "X-Privasys-Voucher-Jti"
# The relying party the voucher was minted for. The runtime cannot check it: it
# knows which attested app is being called, not which relying party the call is
# serving. We do, because it is in the request we are answering. Without this
# comparison a voucher bought by one relying party paid for a disclosure to
# another.
_VOUCHER_RP_ID_HEADER = "X-Privasys-Voucher-Rp-Id"


def _b64u_field(payload: dict, name: str) -> bytes:
    v = payload.get(name)
    if not isinstance(v, str) or not v:
        raise ValueError(f"{name} (base64url string) is required")
    return crypto.b64u_decode(v)


def _require(payload: dict, name: str):
    v = payload.get(name)
    if v in (None, ""):
        raise ValueError(f"{name} is required")
    return v


class Handler(http.server.BaseHTTPRequestHandler):
    # ── helpers ──────────────────────────────────────────────────────────
    def _json(self, status: int, payload: dict) -> None:
        # Drain any unread request body first: answering (and closing) with
        # bytes still in flight makes the peer's write fail with a broken pipe,
        # so the status below never reaches it. Bit us in production: a gate
        # refusal of a large upload surfaced client-side as a raw socket error.
        self._drain_body()
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _declared_length(self) -> int:
        try:
            return int(self.headers.get("Content-Length", "0") or 0)
        except ValueError:
            return 0

    def _drain_body(self) -> None:
        remaining = self._declared_length() - getattr(self, "_body_read", 0)
        while remaining > 0:
            chunk = self.rfile.read(min(remaining, 1 << 16))
            if not chunk:
                break
            remaining -= len(chunk)
        self._body_read = self._declared_length()

    def _body(self) -> dict:
        length = self._declared_length()
        raw = self.rfile.read(length) if length else b"{}"
        self._body_read = length
        return json.loads(raw or b"{}")

    def _raw_body(self) -> bytes:
        length = self._declared_length()
        self._body_read = length
        return self.rfile.read(length) if length else b""

    def _binary_upload(self) -> bool:
        """True when the caller is POSTing the payload as raw bytes.

        A master list is ~865 KB of DER; base64 inflates it by a third for no
        gain now that the call arrives over a sealed session rather than a JSON
        control-plane proxy. Sealed envelopes carry binary bodies fine, so
        /configure accepts either: JSON with the base64 field (what the CLI,
        MCP and agents send) or the bytes themselves under a binary
        Content-Type.
        """
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        return ctype in ("application/pkcs7-mime", "application/pkcs7-signature", "application/octet-stream")

    def _frozen(self, path: str) -> bool:
        if path in _OPEN_PATHS:
            return False
        with _CONFIG_LOCK:
            return not _CONFIGURED

    # ── GET ──────────────────────────────────────────────────────────────
    def do_GET(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if self._frozen(path):
            self._json(503, {"error": "app is awaiting initial configuration"})
            return
        if path == "/health":
            self._json(200, {"status": "healthy"})
        elif path == "/version":
            self._json(200, {"version": config.APP_VERSION})
        elif path == "/.well-known/jwks.json":
            pub = _SIGNING_KEY.public()
            self._json(200, {"keys": [pub.jwk(_SIGNING_KEY.kid)]})
        elif path == "/.well-known/privasys-manifest":
            if _MANIFEST is None:
                self._json(404, {"error": "manifest not bundled in this build"})
            else:
                self._json(200, _MANIFEST)
        elif path == "/.well-known/jwt-vc-issuer":
            # SD-JWT VC issuer metadata (draft-ietf-oauth-sd-jwt-vc): relying
            # parties resolve the disclosure-token `iss` here to get the keys.
            pub = _SIGNING_KEY.public()
            self._json(200, {"issuer": config.issuer(self.headers.get("Host")),
                             "jwks": {"keys": [pub.jwk(_SIGNING_KEY.kid)]}})
        elif path == "/signing-key/status":
            # What the certificate should attest at SIGNING_KEY_OID, for an
            # auditor to compare; the comparison itself is against the cert.
            self._json(200, {"digest": _SIGNING_KEY.spki_sha256().hex(),
                             "kid": _SIGNING_KEY.kid,
                             "oid": config.SIGNING_KEY_OID})
        elif path in ("/trust-anchors", "/trust-anchors/status"):
            self._json(200, {"digest": trust_anchors.digest_hex(),
                             "count": trust_anchors.count(),
                             "oid": config.TRUST_ANCHORS_OID})
        elif path in ("/wallet-provider-jwks", "/wallet-provider-jwks/status"):
            self._json(200, {"digest": wia.digest_hex(),
                             "count": wia.count(),
                             "oid": config.WALLET_PROVIDER_JWKS_OID,
                             "require_wia": config.REQUIRE_WIA})
        else:
            self._json(404, {"error": "not found"})

    # ── POST ─────────────────────────────────────────────────────────────
    def do_POST(self) -> None:  # noqa: N802
        path = urlparse(self.path).path
        if path == "/configure":
            self._configure()
            return
        if self._frozen(path):
            self._json(503, {"error": "app is awaiting initial configuration"})
            return
        try:
            body = self._body()
        except json.JSONDecodeError:
            self._json(400, {"error": "invalid JSON body"})
            return

        try:
            if path == "/read-mrz":
                self._read_mrz(body)
            elif path == "/aa-challenge":
                self._aa_challenge()
            elif path == "/rebind-challenge":
                self._rebind_challenge()
            elif path == "/rebind":
                self._rebind(body)
            elif path == "/verify-identity":
                self._verify_identity(body)
            elif path == "/prove/age-over":
                self._prove(body, self._do_age_over, path)
            elif path == "/prove/age-band":
                self._prove(body, self._do_age_band, path)
            elif path == "/prove/field":
                self._prove(body, self._do_field, path)
            elif path == "/prove/document-valid":
                self._prove(body, self._do_document_valid, path)
            elif path == "/prove/presence":
                self._prove(body, self._do_presence, path)
            elif path == "/trust-anchors":
                # Rotation is NOT a separate endpoint: the anchor set is only
                # ever (re)provisioned via /configure, the app's single config
                # surface, which the enclave runtime gates to the app's
                # owners/admins on every call (the configure-authz standard).
                # A second mutation path here would bypass that gate over
                # direct RA-TLS.
                self._json(410, {"error": "rotate trust anchors via /configure (owner/admin-gated)"})
            elif path == "/trust-anchors/status":
                # POST-able mirror of GET /trust-anchors: the platform RPC proxy
                # invokes every tool as POST, and the rotation POST above must
                # not double as the status probe.
                self._json(200, {"digest": trust_anchors.digest_hex(),
                                 "count": trust_anchors.count(),
                                 "oid": config.TRUST_ANCHORS_OID})
            elif path == "/wallet-provider-jwks/status":
                # POST-able mirror of GET /wallet-provider-jwks (RPC proxy).
                # Rotation is via /configure only (owner/admin-gated), like anchors.
                self._json(200, {"digest": wia.digest_hex(),
                                 "count": wia.count(),
                                 "oid": config.WALLET_PROVIDER_JWKS_OID,
                                 "require_wia": config.REQUIRE_WIA})
            else:
                self._json(404, {"error": "not found"})
        except crypto.KeyNotAttested as exc:
            # Nothing was signed. Retryable: the next call republishes.
            self._json(503, {"error": str(exc)})
        except (ValueError, VerificationError) as exc:
            self._json(400, {"error": str(exc)})
        except Exception as exc:  # noqa: BLE001
            self._json(500, {"error": str(exc)})

    # ── endpoints ─────────────────────────────────────────────────────────
    def _configure(self) -> None:
        raw_ml: bytes | None = None
        if self._binary_upload():
            raw_ml = self._raw_body()
            if not raw_ml:
                self._json(400, {"error": "empty body: send the master list bytes or JSON with master_list_cms"})
                return
            body: dict = {}
        else:
            try:
                body = self._body()
            except json.JSONDecodeError:
                self._json(400, {"error": "invalid JSON body"})
                return
        try:
            # Trust anchors are supplied ONLY as a raw ICAO CSCA Master List: the
            # verifier validates its CMS signature and that it chains to the pinned
            # ICAO/UN CSCA root, then stores the contained CSCAs. There is no raw,
            # unsigned anchor path — that would defeat the verification.
            #
            # The wallet-provider JWKS (for Wallet Instance Attestation) is an
            # optional second input on this same owner/admin-gated surface. Either
            # may be supplied; a JWKS-only call rotates the WIA keys once the
            # anchors are already in force (a restart persists both).
            ml_b64 = body.get("master_list_cms")
            wp_jwks = body.get("wallet_provider_jwks")
            # A form sends an untouched field as "" (or {}): that is no value,
            # not a JWKS to reject.
            if wp_jwks in ("", {}) or (isinstance(wp_jwks, str) and not wp_jwks.strip()):
                wp_jwks = None
            # The strict WIA platforms mirror privasys.id's IDP_WIA_STRICT_PLATFORMS.
            strict = body.get("wia_strict_platforms")
            if raw_ml is None and not ml_b64 and wp_jwks is None and strict is None:
                self._json(400, {"error": "master_list_cms (base64 ICAO CSCA Master List) is required"})
                return
            import base64
            if raw_ml is not None:
                trust_anchors.set_anchors(master_list.verify_and_extract(raw_ml))
            elif ml_b64:
                trust_anchors.set_anchors(master_list.verify_and_extract(base64.b64decode(ml_b64)))
            if wp_jwks is not None:
                wia.set_jwks(wp_jwks if isinstance(wp_jwks, dict) else json.loads(wp_jwks))
            if strict is not None:
                wia.set_strict_platforms(strict)
            # The freeze only lifts once the CSCA anchors exist (a JWKS alone
            # cannot operate — Passive Authentication needs the CSCAs). This also
            # holds for a JWKS-only follow-up call against already-persisted anchors.
            if not trust_anchors.load():
                self._json(400, {"error": "master_list_cms is required to complete configuration"})
                return
            # Before the freeze lifts: no token is issued by a verifier whose
            # certificate does not yet attest the key that signs it.
            publish_signing_key_oid()
            if manager.available():
                manager.config_complete()
        except master_list.MasterListError as exc:
            self._json(400, {"error": f"master list rejected: {exc}"})
            return
        except ValueError as exc:
            self._json(400, {"error": f"wallet_provider_jwks rejected: {exc}"})
            return
        except Exception as exc:  # noqa: BLE001 — surface manager/validation error
            self._json(500, {"error": str(exc)})
            return
        global _CONFIGURED
        with _CONFIG_LOCK:
            _CONFIGURED = True
        self._json(200, {"status": "configured",
                         "trust_anchors_digest": trust_anchors.digest_hex(),
                         "wallet_provider_jwks_digest": wia.digest_hex()})

    def _read_mrz(self, body: dict) -> None:
        """Pre-NFC step: OCR the data-page image with OmniMRZ and return the
        BAC/PACE access-key fields (document number + birth/expiry dates). The
        on-device OCR is unreliable on the OCR-B MRZ, so the wallet unlocks the
        chip with this enclave-grade read instead. Raw image stays only for this
        RA-TLS hop; nothing is persisted.

        WIA-gated like verify_identity (Bertrand, 2026-08-01): the enclave OCR
        is wallet-only — without the gate this is a free document-reading API
        for anyone. The holder key rides along solely to bind the WIA's
        cnf.jwk; nothing else here uses it. When enforcement is relaxed
        (REQUIRE_WIA=false, dev/tests) a WIA-less call still passes and
        holder_pub stays optional, so pre-gate clients keep working there."""
        if body.get("wia"):
            self._enforce_wia(body, _b64u_field(body, "holder_pub"))
        elif config.REQUIRE_WIA:
            raise VerificationError("a Wallet Instance Attestation is required")
        from verifier import doc_ocr  # lazy: keep PaddleOCR off the startup path
        image = body.get("doc_image")
        if not isinstance(image, str) or not image:
            raise ValueError("doc_image (base64) is required")
        try:
            raw = base64.b64decode(image, validate=False)
        except Exception as exc:  # noqa: BLE001
            raise ValueError("doc_image is not valid base64") from exc
        ocr = doc_ocr.read_mrz(raw)
        try:
            fields = mrz.mrz_access_fields(ocr.get("mrz") or "")
        except mrz.MRZError as exc:
            # OCR could not produce a usable, check-digit-valid MRZ — ask the
            # client to retake rather than attempt the chip with a bad key.
            self._json(422, {"error": f"could not read the document MRZ: {exc}",
                             "is_screenshot": ocr.get("is_screenshot")})
            return
        self._json(200, {**fields, "is_screenshot": ocr.get("is_screenshot")})

    def _aa_challenge(self) -> None:
        """Issue a fresh Active Authentication challenge the chip must sign. The
        nonce is wrapped in a short-lived JWS the enclave signs, so freshness is
        verified statelessly when the chip's signature comes back."""
        nonce = os.urandom(8)
        exp = int(time.time()) + config.AA_CHALLENGE_TTL_SECONDS
        token = crypto.jws_sign(
            {"n": crypto.b64u_encode(nonce), "exp": exp},
            _SIGNING_KEY, config.AA_CHALLENGE_TYP)
        self._json(200, {"challenge": crypto.b64u_encode(nonce), "token": token})

    def _check_active_auth(self, body: dict, dgs: dict) -> bool:
        """When the chip carries DG15, the holder must prove the chip is genuine
        via Active Authentication: the chip signs a fresh per-read challenge with
        the non-extractable AA private key whose public half is in DG15. A clone
        lacks that key and cannot produce a valid signature over any challenge.

        Two challenge sources are accepted:
          - **enclave-issued** (`aa.token` present) — the challenge came from
            /aa-challenge and is bound in a short-lived JWS we signed, so we
            verify its freshness ourselves. Used by clients that drive the chip
            APDUs directly (e.g. the CLI).
          - **chip-read** (no `token`) — the reader owns the NFC session and
            issues its own random per-read challenge (e.g. NFCPassportReader on
            iOS), relaying the challenge it used plus the chip's signature. We
            can't attest that challenge's freshness, but it is fresh-random per
            read and the anti-clone property holds regardless.

        Returns True when the signature verifies, False when the AA key type is
        not yet verifiable (RSA / ISO 9796-2). Raises VerificationError on a
        missing block or a bad signature (a clone)."""
        if 15 not in dgs:
            return False
        blk = body.get("aa")
        if not isinstance(blk, dict):
            raise VerificationError("DG15 present: Active Authentication is required")
        challenge_b64 = blk.get("challenge", "")
        if not challenge_b64:
            raise VerificationError("Active Authentication challenge is required")
        token = blk.get("token")
        if token:
            try:
                payload = crypto.jws_verify(token, _SIGNING_KEY.public())
            except ValueError as exc:
                raise VerificationError("invalid Active Authentication challenge token") from exc
            if int(payload.get("exp", 0)) < int(time.time()):
                raise VerificationError("Active Authentication challenge expired")
            if payload.get("n") != challenge_b64:
                raise VerificationError("Active Authentication challenge mismatch")
        try:
            aa.verify(dgs[15], crypto.b64u_decode(challenge_b64),
                      _b64u_field(blk, "signature"))
            return True
        except aa.AAUnsupported:
            return False  # recorded as chip_auth=false; not yet enforced
        except aa.AAError as exc:
            raise VerificationError(f"Active Authentication failed: {exc}") from exc

    def _enforce_wia(self, body: dict, holder_pub_raw: bytes) -> None:
        """Wallet Instance Attestation gate. Free verification must be wallet-only
        by construction: a valid WIA proves the holder key lives in genuine
        hardware inside our genuine app, and its cnf.jwk must bind exactly this
        holder key. Behind IDENTITY_VERIFIER_REQUIRE_WIA (fail-open → enforce):
        when off, a missing WIA is allowed and an invalid one is logged but not
        fatal (so a partial-coverage fleet keeps working); when on, absence or
        invalidity is rejected. Read config.REQUIRE_WIA live so tests/rollout can
        flip it without restart."""
        token = body.get("wia")
        if not token:
            if config.REQUIRE_WIA:
                raise VerificationError("a Wallet Instance Attestation is required")
            return
        try:
            wia.verify_wia(token, holder_pub_raw)
        except ValueError as exc:
            if config.REQUIRE_WIA:
                raise VerificationError(f"Wallet Instance Attestation rejected: {exc}") from exc
            # Rollout: do not break verification on a bad WIA before enforcement,
            # but never let it pass silently — surface it in the container logs.
            print(f"identity-verifier: WIA present but invalid (not enforced): {exc}")

    def _holder_key(self, blk, msg: bytes) -> str:
        """Check a holder block {hk_pub, salt, sig}: the key the wallet derives
        from its seed for this verifier, the same on all the holder's devices.
        Returns the commitment to it."""
        if not isinstance(blk, dict):
            raise VerificationError("holder {hk_pub, salt, sig} is required")
        hk_pub = _b64u_field(blk, "hk_pub")
        salt = _b64u_field(blk, "salt")
        if len(salt) != 16:
            raise VerificationError("holder.salt must be 16 bytes")
        try:
            ok = crypto.PublicKey.from_raw(hk_pub).verify(msg, _b64u_field(blk, "sig"))
        except Exception as exc:  # noqa: BLE001 — malformed key
            raise VerificationError("holder.hk_pub is not a P-256 key") from exc
        if not ok:
            raise VerificationError("the holder signature does not verify")
        return crypto.holder_commitment(hk_pub, salt)

    def _rebind_challenge(self) -> None:
        nonce = crypto.b64u_encode(os.urandom(16))
        exp = int(time.time()) + config.REBIND_CHALLENGE_TTL_SECONDS
        token = crypto.jws_sign({"n": nonce, "exp": exp}, _SIGNING_KEY, config.REBIND_CHALLENGE_TYP)
        self._json(200, {"challenge": token, "expires_at": exp})

    def _spend_rebind_challenge(self, token: str) -> None:
        try:
            payload = crypto.jws_verify(token, _SIGNING_KEY.public())
        except ValueError as exc:
            raise VerificationError("the challenge is not one this verifier issued") from exc
        now = int(time.time())
        if int(payload.get("exp", 0)) < now:
            raise VerificationError("the challenge has expired; ask for a new one")
        with _SPENT_LOCK:
            for n, exp in list(_SPENT_CHALLENGES.items()):
                if exp < now:
                    del _SPENT_CHALLENGES[n]
            if payload.get("n") in _SPENT_CHALLENGES:
                raise VerificationError("the challenge was already used")
            _SPENT_CHALLENGES[payload.get("n")] = int(payload["exp"])

    def _rebind(self, body: dict) -> None:
        """Re-issue an IVR for another device of the same holder.

        The new device signs with its hardware key (and carries a WIA for it),
        and the holder key proves it is the same holder: it must open the
        IVR's holder commitment. An IVR issued before holder commitments has
        none, so the device it is bound to signs once more to add one; after
        that, every device of the holder can rebind it without the first."""
        ivr = receipt.verify_ivr(_require(body, "ivr"), _SIGNING_KEY.public())
        challenge = _require(body, "challenge")
        msg = receipt.rebind_message(ivr["jti"], challenge)
        new_pub = _b64u_field(body, "holder_pub")
        if not crypto.PublicKey.from_raw(new_pub).verify(msg, _b64u_field(body, "holder_sig")):
            raise VerificationError("the device signature does not verify")
        self._enforce_wia(body, new_pub)
        commitment = self._holder_key(body.get("holder"), msg)
        held = ivr.get("holder_commitment")
        if held:
            if held != commitment:
                raise VerificationError("the IVR belongs to another holder")
        else:
            legacy = body.get("legacy")
            if not isinstance(legacy, dict):
                raise VerificationError(
                    "this IVR predates holder keys: the device it is bound to must sign (legacy)")
            old_pub = _b64u_field(legacy, "holder_pub")
            if crypto.holder_binding(old_pub) != ivr.get("holder_binding"):
                raise VerificationError("legacy.holder_pub is not the key the IVR is bound to")
            if not crypto.PublicKey.from_raw(old_pub).verify(msg, _b64u_field(legacy, "holder_sig")):
                raise VerificationError("the legacy device signature does not verify")
        self._spend_rebind_challenge(challenge)
        self._json(200, {"ivr": receipt.rebind_ivr(_SIGNING_KEY, config.MEASUREMENT, ivr,
                                                   new_pub, commitment)})

    def _verify_identity(self, body: dict) -> None:
        holder_pub = _b64u_field(body, "holder_pub")
        self._enforce_wia(body, holder_pub)
        # Optional: the holder key, so the IVR can later be rebound to the
        # holder's other devices. Checked before the heavy verification.
        commitment = None
        if body.get("holder") is not None:
            commitment = self._holder_key(body["holder"], receipt.holder_key_message(holder_pub))
        doc, dgs = authenticate_and_extract(body)
        doc.chip_auth = self._check_active_auth(body, dgs)
        bio = match_biometric(body, dgs)
        # Hard gate: the live capture must match the document portrait (and pass
        # liveness when a PAD model is provisioned — both folded into face_match).
        # Without this the enclave would issue an IVR for a genuine document
        # presented with someone else's face: the relying-party gate (verify_ivr)
        # rejects such an IVR, but the wallet's own "verify my ID" step treats any
        # 200 as success, so the mismatch must fail here, at issuance.
        if not bio.face_match:
            raise VerificationError("the live face does not match the document portrait")
        # Commit the DG2 portrait alongside the text fields so the wallet can
        # later prove FRESH holder presence (/prove/presence) against exactly
        # this document's photo, and disclose the photo itself as the certified
        # picture_id field, without the enclave retaining it.
        ivr, salts = receipt.build_ivr(
            _SIGNING_KEY, config.MEASUREMENT, doc, bio, holder_pub,
            dg2=dgs.get(2, b""), holder_commitment=commitment,
        )
        # `salts` go to the client so it can later open commitments; the enclave
        # keeps nothing. The client auto-fills its profile from doc.fields as
        # gov-assurance attributes (kyc-enclave-design §2.1).
        self._json(200, {"ivr": ivr, "salts": salts, "fields": doc.fields,
                         "viz_match": doc.viz_match})

    def _prove(self, body: dict, fn, path: str) -> None:
        """Shared pre-flight for every derivation: verify IVR + holder binding,
        gate on the relying party's paid disclosure voucher, then run the
        specific derivation `fn(ivr, sub, rp_id, body, iss, holder_pub)`. `iss`
        (from the request Host, i.e. our public origin) and the holder key
        (→ cnf.jwk) go into the SD-JWT VC."""
        ivr = receipt.verify_ivr(_require(body, "ivr"), _SIGNING_KEY.public())
        sub = _require(body, "sub")
        rp_id = _require(body, "rp_id")
        holder_pub = _b64u_field(body, "holder_pub")
        self._enforce_wia(body, holder_pub)
        jti = self._voucher_gate(path, body, rp_id)
        nonce = _require(body, "nonce")
        ts = int(_require(body, "ts"))
        holder_sig = _b64u_field(body, "holder_sig")
        iss = config.issuer(self.headers.get("Host"))

        # Everything ABOVE raises → 4xx → the runtime RELEASES the voucher:
        # the ceremony never ran (malformed request, uncovered claim, invalid
        # IVR). From HERE the ceremony is ESTABLISHED and the work is CHARGED:
        # pass or fail we return 200 (→ settle). A failed gate mints a SIGNED
        # failure receipt carrying only `failure.retryable` — the enclave did
        # its job, and a free failure path would make brute-forcing free.
        claim = self._claim_for(path, body)
        token: str
        try:
            receipt.check_holder(ivr, holder_pub, rp_id, nonce, ts, holder_sig)
            token = fn(ivr, sub, rp_id, body, iss, holder_pub, jti or None)
        except receipt.CeremonyFailure as cf:
            token = receipt.failure_token(_SIGNING_KEY, ivr, sub, rp_id, claim,
                                          cf.retryable, iss, holder_pub, jti or None)
        except ValueError:
            # Holder-binding / freshness failures (check_holder): an attack
            # signal, never user-retryable — and deliberately indistinct.
            token = receipt.failure_token(_SIGNING_KEY, ivr, sub, rp_id, claim,
                                          False, iss, holder_pub, jti or None)
        resp = {"token": token}
        if jti:
            # Echo the settlement handle so the disclosure is auditable against
            # the reservation the runtime settles.
            resp["voucher_jti"] = jti
        self._json(200, resp)

    def _claim_for(self, path: str, body: dict) -> str:
        """The claim name a derivation discloses (failure receipts need it
        before the derivation runs)."""
        key = self._attr_key_for(path, body)
        return key.removeprefix("privasys:") if key else "unknown"

    def _attr_key_for(self, path: str, body: dict) -> str:
        """The marketplace attribute key a prove_* discloses, in the provider-
        namespaced form the voucher authorises."""
        if path == "/prove/age-over":
            return f"privasys:age_over_{int(body.get('threshold', 0))}"
        if path == "/prove/age-band":
            return "privasys:age_band"
        if path == "/prove/document-valid":
            return "privasys:document_valid"
        if path == "/prove/presence":
            return "privasys:holder_present"
        if path == "/prove/field":
            return f"privasys:{body.get('field', '')}"
        return ""

    def _voucher_gate(self, path: str, body: dict, rp_id: str) -> str:
        """Paid-disclosure gate. When the runtime has verified an RP voucher it
        injects the authorised attribute keys as a trusted header; the requested
        attribute must be among them. A holder proving their OWN attributes (no
        paying RP) carries no voucher and is exempt. Returns the voucher jti when
        one was consumed (for audit), else the empty string. Raises when a
        voucher is present but does not authorise this attribute, or when one is
        required for a non-self relying party and absent."""
        authorised = [c for c in self.headers.get(_VOUCHER_CLAIMS_HEADER, "").split(",") if c]
        key = self._attr_key_for(path, body)
        if authorised:
            if key not in authorised:
                raise VerificationError(f"the disclosure voucher does not authorise {key}")
            paid_for = self.headers.get(_VOUCHER_RP_ID_HEADER, "").strip()
            if paid_for and paid_for != rp_id:
                raise VerificationError(
                    "the disclosure voucher was issued for another relying party")
            return self.headers.get(_VOUCHER_JTI_HEADER, "")
        if config.REQUIRE_VOUCHER and rp_id not in config.SELF_AUDIENCES:
            raise VerificationError("a paid disclosure voucher is required for this relying party")
        return ""

    def _do_age_over(self, ivr, sub, rp_id, body, iss, holder_pub, jti=None) -> str:
        return receipt.prove_age_over(
            _SIGNING_KEY, ivr, sub, rp_id,
            _require(body, "birthdate"), _require(body, "salt"),
            _require(body, "threshold"), iss, holder_pub, voucher_jti=jti,
        )

    def _do_age_band(self, ivr, sub, rp_id, body, iss, holder_pub, jti=None) -> str:
        return receipt.prove_age_band(
            _SIGNING_KEY, ivr, sub, rp_id,
            _require(body, "birthdate"), _require(body, "salt"),
            body.get("bands"), iss, holder_pub, voucher_jti=jti,
        )

    def _do_field(self, ivr, sub, rp_id, body, iss, holder_pub, jti=None) -> str:
        return receipt.prove_field(
            _SIGNING_KEY, ivr, sub, rp_id,
            _require(body, "field"), _require(body, "value"), _require(body, "salt"),
            iss, holder_pub, voucher_jti=jti,
        )

    def _do_document_valid(self, ivr, sub, rp_id, body, iss, holder_pub, jti=None) -> str:
        return receipt.prove_document_valid(_SIGNING_KEY, ivr, sub, rp_id,
                                            iss, holder_pub, voucher_jti=jti)

    def _do_presence(self, ivr, sub, rp_id, body, iss, holder_pub, jti=None) -> str:
        """Fresh holder presence: selfie + liveness against the committed DG2
        portrait. `dg2` is the b64url portrait exactly as committed at verify
        time; `selfie` is a standard-base64 fresh capture. Fail closed — a
        non-match raises (400), so the runtime releases the RP's voucher hold
        rather than settling a failed check."""
        dg2_b64u = _require(body, "dg2")
        salt = _require(body, "salt")
        try:
            selfie = base64.b64decode(_require(body, "selfie"), validate=False)
        except Exception as exc:  # noqa: BLE001
            raise ValueError("selfie must be base64") from exc
        from verifier import biometrics
        try:
            bio = biometrics.match(crypto.b64u_decode(dg2_b64u), selfie)
        except biometrics.BiometricError as exc:
            raise VerificationError(str(exc)) from exc
        return receipt.prove_presence(
            _SIGNING_KEY, ivr, sub, rp_id, dg2_b64u, salt, bio, iss, holder_pub,
            voucher_jti=jti,
        )

    def log_message(self, fmt: str, *args: object) -> None:  # noqa: A002
        pass


if __name__ == "__main__":
    # Lift the startup freeze if trust anchors were already loaded on a previous
    # run and persisted on the per-app sealed volume. Without this a restart or
    # redeploy leaves an already-configured verifier frozen (503 on every POST
    # but /configure) until /configure is sent again — which, with a large body
    # like a selfie, surfaces on the client as a broken pipe rather than a clean
    # 503, because the handler returns without draining the request body.
    if trust_anchors.load():
        _CONFIGURED = True
        print(f"identity-verifier: resuming with persisted trust anchors "
              f"({trust_anchors.count()} CSCA, digest={trust_anchors.digest_hex()[:12]})",
              flush=True)
        # Self-recover the manager-level freeze gate too: it re-arms in memory
        # on every restart, so without this a redeploy stays 503 at the routing
        # layer until an owner re-sends /configure (the kmip-gateway pattern).
        if manager.available():
            try:
                manager.config_complete()
            except Exception as exc:  # noqa: BLE001 — non-fatal, owner can re-configure
                print(f"identity-verifier: config-complete self-recovery failed: {exc}",
                      flush=True)
            # The attested runtime OIDs (anchor-set digest, WIA JWKS digest)
            # live only in the manager's leaf-cert state, which a restart
            # discards and nothing platform-side replays — republish them with
            # the freeze lift, or a restarted verifier serves anchors its cert
            # no longer attests (prod, 2026-08-01).
            try:
                trust_anchors.republish_oid()
                wia.republish_oid()
            except Exception as exc:  # noqa: BLE001 — non-fatal, /configure republishes
                print(f"identity-verifier: attested-OID republish failed: {exc}",
                      flush=True)
            # Not best-effort in effect: until this succeeds the signing gate
            # refuses every signature (and retries the publish each time).
            try:
                publish_signing_key_oid()
            except Exception as exc:  # noqa: BLE001
                print(f"identity-verifier: signing-key OID publish failed, signing stays closed: {exc}",
                      flush=True)

    # The platform allocates a unique host port per app and passes it as $PORT
    # (host networking -> listen port == host port; see management-service
    # migration 034 / bug #43). $PORT is required — no hard-coded fallback.
    _port = os.environ.get("PORT")
    if not _port:
        raise SystemExit("PORT environment variable is required")
    port = int(_port)
    threading.Thread(target=wia.log_counts_forever, daemon=True).start()
    server = http.server.HTTPServer(("0.0.0.0", port), Handler)
    print(f"identity-verifier listening on :{port} (kid={_SIGNING_KEY.kid}, configured={_CONFIGURED})")
    server.serve_forever()
