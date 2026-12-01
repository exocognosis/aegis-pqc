"""ML-DSA-65 (FIPS 204) bundle signing and verification, via pqcrypto.
Standard single-signer ML-DSA only. No threshold design (patent gate).
Verification always requires a pinned signer fingerprint: the public key
embedded in a bundle is used only after its fingerprint matches a trusted one."""
import os
from . import keystore
from .attest import fingerprint, signing_message

KEY_FILE = "aegis.key.json"


def _ml():
    from pqcrypto.sign import ml_dsa_65
    return ml_dsa_65


def keygen():
    """Create the local bundle-signing key. Refuses to overwrite an existing one."""
    pk, sk = _ml().keygen()
    rec = {"algorithm": "ML-DSA-65", "key_id": keystore.fp(pk), "created_at_utc": keystore.now(),
           "public_key": keystore.b64(pk), "secret_key": keystore.b64(sk)}
    keystore.write_new(KEY_FILE, rec)
    return rec["key_id"]


def load_keypair():
    d = keystore.load(KEY_FILE)
    return keystore.unb64(d["public_key"]), keystore.unb64(d["secret_key"])


def sign_message(message: bytes):
    if os.environ.get("AEGIS_SIGNER") == "kms":
        from .kms_signer import KMSSigner
        return KMSSigner().sign_message(message)
    pk, sk = load_keypair()
    return {"algorithm": "ML-DSA-65 (FIPS 204)", "status": "SIGNED", "backend": "local-key-file",
            "key_id": fingerprint(pk), "public_key_b64": keystore.b64(pk),
            "signature_b64": keystore.b64(_ml().sign(sk, message)),
            "signed_message": "AEGIS-BUNDLE-v1 || hex(SHA3-256(canonical_json(bundle - signature)))"}


def trusted_from_env():
    return [t.strip().lower() for t in os.environ.get("AEGIS_TRUSTED_KEYS", "").split(",") if t.strip()]


def verify_bundle(bundle, trusted=None):
    """Return (ok, message). trusted: list of signer fingerprints (hex)."""
    trusted = [t.lower() for t in (trusted if trusted is not None else trusted_from_env())]
    s = bundle.get("signature") or {}
    if s.get("status") != "SIGNED":
        return False, "bundle is unsigned"
    if not trusted:
        return False, "no trusted signer pinned (pass --trust <fingerprint> or set AEGIS_TRUSTED_KEYS)"
    try:
        pk = keystore.unb64(s["public_key_b64"])
        fp = fingerprint(pk)
        if fp not in trusted:
            return False, f"signer {fp[:16]}... is not a trusted key"
        body = {k: v for k, v in bundle.items() if k != "signature"}
        _ml().verify(pk, signing_message(body), keystore.unb64(s["signature_b64"]))
        return True, f"ML-DSA-65 signature valid over full bundle; signer {fp[:16]}... (pinned)"
    except Exception as e:
        return False, f"verification failed: {type(e).__name__}"
