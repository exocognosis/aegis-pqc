"""Re-anchor engine: the TNFL fix, operationalized.
Countersigns existing long-lived evidence under BOTH standardized signature
schemes: ML-DSA-65 (FIPS 204) and SLH-DSA-SHA2-128f (FIPS 205).

The signed payload binds the evidence hash, timestamp and label; verification
recomputes that payload from the record and the evidence, so no field can be
swapped. Both signer keys must match pinned fingerprints.

Limitation: anchored_at_utc is the signer's own clock. It proves when the
signer claims to have signed, not when the evidence existed. Pair the anchor
with an RFC 3161 timestamp or a transparency-log entry for third-party time."""
import hashlib
from . import keystore

ANCHOR_KEY_FILE = "anchor.key.json"
PREFIX = "AEGIS-REANCHOR-1"


def _algs():
    from pqcrypto.sign import ml_dsa_65, slh_dsa_sha2_128f
    return ml_dsa_65, slh_dsa_sha2_128f


def keygen():
    ml, slh = _algs()
    ml_pk, ml_sk = ml.keygen(); slh_pk, slh_sk = slh.keygen()
    keystore.write_new(ANCHOR_KEY_FILE, {
        "created_at_utc": keystore.now(),
        "ml_pk": keystore.b64(ml_pk), "ml_sk": keystore.b64(ml_sk),
        "slh_pk": keystore.b64(slh_pk), "slh_sk": keystore.b64(slh_sk)})
    return keystore.fp(ml_pk), keystore.fp(slh_pk)


def _keys():
    d = keystore.load(ANCHOR_KEY_FILE)
    return tuple(keystore.unb64(d[k]) for k in ("ml_pk", "ml_sk", "slh_pk", "slh_sk"))


def _payload(digest, ts, label):
    if "|" in label:
        raise ValueError("label must not contain '|'")
    return f"{PREFIX}|{digest}|{ts}|{label}".encode()


def reanchor(evidence: bytes, label: str = ""):
    ml, slh = _algs()
    ml_pk, ml_sk, slh_pk, slh_sk = _keys()
    digest = hashlib.sha3_256(evidence).hexdigest()
    ts = keystore.now()
    payload = _payload(digest, ts, label)
    return {"anchor_version": "2", "label": label, "anchored_at_utc": ts,
            "timestamp_source": "self-asserted signer clock (not an RFC 3161 token)",
            "evidence_sha3_256": digest, "evidence_bytes": len(evidence),
            "payload": payload.decode(),
            "ml_dsa_65": {"standard": "FIPS 204", "key_id": keystore.fp(ml_pk),
                          "public_key_b64": keystore.b64(ml_pk),
                          "signature_b64": keystore.b64(ml.sign(ml_sk, payload))},
            "slh_dsa_sha2_128f": {"standard": "FIPS 205", "key_id": keystore.fp(slh_pk),
                                  "public_key_b64": keystore.b64(slh_pk),
                                  "signature_b64": keystore.b64(slh.sign(slh_sk, payload))},
            "meaning": "The signer countersigned evidence with this exact SHA3-256 hash under FIPS 204 and FIPS 205."}


def verify_anchor(anchor, evidence: bytes, trusted=None):
    """trusted: fingerprints that must include BOTH the ML-DSA and SLH-DSA keys."""
    from .signing import trusted_from_env
    ml, slh = _algs()
    trusted = {t.lower() for t in (trusted if trusted is not None else trusted_from_env())}
    checks = {}
    digest = hashlib.sha3_256(evidence).hexdigest()
    checks["evidence_hash_matches"] = digest == anchor.get("evidence_sha3_256")
    try:
        expected = _payload(digest, anchor["anchored_at_utc"], anchor.get("label", ""))
    except Exception:
        expected = None
    checks["payload_binds_evidence"] = expected is not None and anchor.get("payload", "").encode() == expected
    for name, alg, field in (("ml_dsa_65", ml, "ml_dsa_65"), ("slh_dsa", slh, "slh_dsa_sha2_128f")):
        try:
            pk = keystore.unb64(anchor[field]["public_key_b64"])
            checks[f"{name}_key_trusted"] = keystore.fp(pk) in trusted
            alg.verify(pk, expected or b"", keystore.unb64(anchor[field]["signature_b64"]))
            checks[f"{name}_valid"] = True
        except Exception:
            checks.setdefault(f"{name}_key_trusted", False)
            checks[f"{name}_valid"] = False
    checks["verdict"] = ("ANCHORED - both FIPS 204 and FIPS 205 signatures valid, bound to the evidence hash, signers pinned"
                         if all(checks.values()) else "FAILED")
    return checks
