"""ML-DSA-65 (FIPS 204) bundle signing and verification, via pqcrypto.
Standard single-signer ML-DSA only.
Verification always requires a pinned signer fingerprint: the public key
embedded in a bundle is used only after its fingerprint matches a trusted one."""
import os
from . import keystore
from .attest import baseline_failures_rejection, fingerprint, signing_message

KEY_FILE = "aegis.key.json"
KEY_FILES = {"ML-DSA-65": KEY_FILE, "ML-DSA-87": "aegis-mldsa87.key.json"}  # 87: --policy cnsa-2.0
_BY_PK_LEN = {1952: "ML-DSA-65", 2592: "ML-DSA-87"}  # FIPS 204 public key sizes


def algorithm_of(public_key: bytes) -> str:
    """The signature algorithm of a raw public key, from its length alone. The `algorithm` text in a signature is
    unsigned, so it never selects anything; the length is covered by the pinned fingerprint."""
    alg = _BY_PK_LEN.get(len(public_key))
    if alg is None:
        raise ValueError("not an ML-DSA-65 or ML-DSA-87 public key")
    return alg


def _ml(algorithm: str = "ML-DSA-65"):
    from pqcrypto.sign import ml_dsa_65, ml_dsa_87
    return {"ML-DSA-65": ml_dsa_65, "ML-DSA-87": ml_dsa_87}[algorithm]


def verify_raw(public_key: bytes, message: bytes, signature: bytes) -> None:
    """Raises unless `signature` is valid; the algorithm follows from the public key."""
    if _ml(algorithm_of(public_key)).verify(public_key, message, signature) is False:
        raise ValueError("bad signature")


def keygen(algorithm: str = "ML-DSA-65"):
    """Create the local bundle-signing key. Refuses to overwrite an existing one."""
    pk, sk = _ml(algorithm).keygen()
    rec = {"algorithm": algorithm, "key_id": keystore.fp(pk), "created_at_utc": keystore.now(),
           "public_key": keystore.b64(pk), "secret_key": keystore.b64(sk)}
    keystore.write_new(KEY_FILES[algorithm], rec)
    return rec["key_id"]


def load_keypair(algorithm: str = "ML-DSA-65"):
    d = keystore.load(KEY_FILES[algorithm])
    return keystore.unb64(d["public_key"]), keystore.unb64(d["secret_key"])


BUNDLE_LABEL = "AEGIS-BUNDLE-v1 || hex(SHA3-256(canonical_json(bundle - signature)))"


def sign_message(message: bytes, label: str = BUNDLE_LABEL, algorithm: str = "ML-DSA-65"):
    """label: the signed_message description carried in the signature (says which domain was signed)."""
    if os.environ.get("AEGIS_SIGNER") == "kms":
        from .kms_signer import KMSSigner
        return KMSSigner().sign_message(message, label, require=algorithm)
    pk, sk = load_keypair(algorithm)
    return {"algorithm": f"{algorithm} (FIPS 204)", "status": "SIGNED", "backend": "local-key-file",
            "key_id": fingerprint(pk), "public_key_b64": keystore.b64(pk),
            "signature_b64": keystore.b64(_ml(algorithm).sign(sk, message)),
            "signed_message": label}


def signer_ready(algorithm: str = "ML-DSA-65") -> str | None:
    """None when this process can sign a bundle now, else the operator hint an unsigned bundle would carry. Checked
    before a gated run, so a missing key or PQC library costs seconds instead of a full mutation gate. The local
    key signs a probe message (catches an unusable key file); KMS is checked for configuration only, never called."""
    try:
        if os.environ.get("AEGIS_SIGNER") == "kms":
            from .kms_signer import kms_status
            s = kms_status()
            if not s["kms_key_id_set"]:
                return "set AEGIS_KMS_KEY_ID for AEGIS_SIGNER=kms"
            return None if s["boto3_available"] else "install boto3 for KMS signing"
        _pk, sk = load_keypair(algorithm)
        _ml(algorithm).sign(sk, b"aegis-signer-preflight")
    except Exception as e:
        from .attest import unsigned_reason
        return unsigned_reason(e)[1]
    return None


def trusted_from_env():
    return [t.strip().lower() for t in os.environ.get("AEGIS_TRUSTED_KEYS", "").split(",") if t.strip()]


def verify_bundle(bundle, trusted=None, max_baseline_failures: int = 0, require_system_gates: bool = False):
    """Return (ok, message). trusted: list of signer fingerprints (hex). max_baseline_failures: the relying party's
    allowance for a format 1.4 bundle's tolerated baseline failures (see attest.baseline_failures_rejection).
    require_system_gates: reject bundles older than 1.5 and not_applicable gates (system_gates.system_gates_rejection;
    a 1.5 bundle's gates are always checked)."""
    baseline_failures_rejection(None, max_baseline_failures)  # validates the allowance before anything is read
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
        verify_raw(pk, signing_message(body), keystore.unb64(s["signature_b64"]))
    except Exception as e:
        return False, f"verification failed: {type(e).__name__}"
    why = baseline_failures_rejection(bundle, max_baseline_failures)
    if why:
        return False, why
    from .system_gates import system_gates_rejection
    why = system_gates_rejection(bundle, require_system_gates)
    if why:
        return False, why
    return True, f"{algorithm_of(pk)} signature valid over full bundle; signer {fp[:16]}... (pinned)"
