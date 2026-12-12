"""Re-anchor engine: the TNFL fix, operationalized.
Countersigns existing long-lived evidence under BOTH standardized signature
schemes: ML-DSA-65 (FIPS 204) and SLH-DSA-SHA2-128f (FIPS 205).

The signed payload binds the evidence hash, timestamp and label; verification
recomputes that payload from the record and the evidence, so no field can be
swapped. Both signer keys must match pinned fingerprints.

Limitation: anchored_at_utc is the signer's own clock. It proves when the
signer claims to have signed, not when the evidence existed. Pass tsa_url
(CLI: --tsa URL) to add an RFC 3161 token over the exact payload bytes as the
unsigned `rfc3161` field (see aegis/rfc3161.py); the verifier then reports the
TSA genTime, checked against a pinned TSA certificate. Pass rekor_url (CLI:
--rekor URL) to log the payload in a Sigstore Rekor transparency log as the
unsigned `rekor` field (see aegis/rekor.py); the verifier then checks the
inclusion proof and the log's signed entry timestamp under a pinned log key."""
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


def reanchor(evidence: bytes, label: str = "", tsa_url=None, tsa_transport=None, rekor_url=None, rekor_transport=None):
    ml, slh = _algs()
    ml_pk, ml_sk, slh_pk, slh_sk = _keys()
    digest = hashlib.sha3_256(evidence).hexdigest()
    ts = keystore.now()
    payload = _payload(digest, ts, label)
    rec = {"anchor_version": "2", "label": label, "anchored_at_utc": ts,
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
    if tsa_url:
        from . import rfc3161
        rec["rfc3161"] = rfc3161.timestamp(payload, tsa_url, tsa_transport)
    if rekor_url:
        from . import rekor
        rec["rekor"] = rekor.log(payload, rekor_url, rekor_transport)
    return rec


def verify_anchor(anchor, evidence: bytes, trusted=None, tsa_trusted=None, not_after=None, require_tsa=False,
                  rekor_keys=None, require_rekor=False):
    """trusted: fingerprints that must include BOTH the ML-DSA and SLH-DSA keys.
    tsa_trusted: SHA-256 fingerprints of TSA signing certificates; needed only when the record carries `rfc3161`.
    not_after: ISO 8601 cutoff, checked against the TSA genTime when a valid pinned token is present.
    require_tsa: a valid token under a pinned TSA is mandatory (rfc3161_required); implied by not_after + TSA pins.
    rekor_keys: PEM bytes of trusted Rekor log keys; needed only when the record carries `rekor`.
    require_rekor: a `rekor` field valid under a pinned log key is mandatory (rekor_required)."""
    from . import rekor
    from . import rfc3161
    from .signing import trusted_from_env
    ml, slh = _algs()
    if not isinstance(anchor, dict):
        return {"record_is_object": False, "verdict": "FAILED"}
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
    pins = tsa_trusted if tsa_trusted is not None else rfc3161.trusted_from_env()
    if "rfc3161" in anchor:
        checks.update(rfc3161.rfc3161_check_record(anchor["rfc3161"], expected or b"", pins))
    rfc3161.rfc3161_apply_cutoff(checks, anchor.get("anchored_at_utc"), not_after)
    rfc3161.rfc3161_apply_required(checks, require_tsa, pins, not_after)
    rpins = rekor_keys if rekor_keys is not None else rekor.pins_from_env()
    if "rekor" in anchor:
        checks.update(rekor.check_record(anchor["rekor"], expected or b"", rpins))
    if require_rekor:
        checks["rekor_required"] = rekor.ok(checks)
    info = {k: checks.pop(k) for k in list(checks) if k in rekor.INFO_KEYS}
    tsa = ", RFC 3161 token valid under a pinned TSA" if "rfc3161" in anchor else ""
    tsa += ", included in a pinned Rekor transparency log" if "rekor" in anchor else ""
    verdict = rfc3161.rfc3161_verdict(checks)
    checks.update(info)
    checks["verdict"] = ("ANCHORED - both FIPS 204 and FIPS 205 signatures valid, bound to the evidence hash, signers pinned"
                         + tsa if verdict else "FAILED")
    return checks
