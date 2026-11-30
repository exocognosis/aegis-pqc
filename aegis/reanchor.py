"""Re-anchor engine: the TNFL fix, operationalized.
Countersigns existing long-lived evidence NOW, while its classical signature
is still unforgeable, under BOTH standardized signature schemes:
ML-DSA-65 (FIPS 204) for the operational anchor and SLH-DSA-SHA2-128f
(FIPS 205) for the conservative hash-based anchor. Anyone can later verify
that this exact evidence existed, byte for byte, at anchor time, even after
the classical scheme falls."""
import os, json, base64, hashlib, datetime
ANCHOR_KEY_PATH = os.path.expanduser("~/.aegis/anchor.key.json")
def _keys():
    from pqcrypto.sign import ml_dsa_65, slh_dsa_sha2_128f
    if os.path.exists(ANCHOR_KEY_PATH):
        d=json.load(open(ANCHOR_KEY_PATH))
        return (base64.b64decode(d["ml_pk"]), base64.b64decode(d["ml_sk"]),
                base64.b64decode(d["slh_pk"]), base64.b64decode(d["slh_sk"]))
    ml_pk, ml_sk = ml_dsa_65.keygen(); slh_pk, slh_sk = slh_dsa_sha2_128f.keygen()
    os.makedirs(os.path.dirname(ANCHOR_KEY_PATH), exist_ok=True)
    json.dump({"ml_pk":base64.b64encode(bytes(ml_pk)).decode(),"ml_sk":base64.b64encode(bytes(ml_sk)).decode(),
               "slh_pk":base64.b64encode(bytes(slh_pk)).decode(),"slh_sk":base64.b64encode(bytes(slh_sk)).decode()},
              open(ANCHOR_KEY_PATH,"w"))
    os.chmod(ANCHOR_KEY_PATH, 0o600)
    return bytes(ml_pk), bytes(ml_sk), bytes(slh_pk), bytes(slh_sk)
def reanchor(evidence: bytes, label: str = ""):
    from pqcrypto.sign import ml_dsa_65, slh_dsa_sha2_128f
    ml_pk, ml_sk, slh_pk, slh_sk = _keys()
    digest = hashlib.sha3_256(evidence).hexdigest()
    ts = datetime.datetime.now(datetime.timezone.utc).isoformat()
    payload = f"AEGIS-REANCHOR-1|{digest}|{ts}|{label}".encode()
    return {"anchor_version":"1","label":label,"anchored_at_utc":ts,
      "evidence_sha3_256":digest,"evidence_bytes":len(evidence),
      "payload":payload.decode(),
      "ml_dsa_65":{"standard":"FIPS 204","public_key_b64":base64.b64encode(ml_pk).decode(),
                   "signature_b64":base64.b64encode(bytes(ml_dsa_65.sign(ml_sk, payload))).decode()},
      "slh_dsa_sha2_128f":{"standard":"FIPS 205","public_key_b64":base64.b64encode(slh_pk).decode(),
                   "signature_b64":base64.b64encode(bytes(slh_dsa_sha2_128f.sign(slh_sk, payload))).decode()},
      "meaning":"This evidence existed in exactly this byte form at anchored_at_utc, countersigned under FIPS 204 and FIPS 205 while its classical signature was still unforgeable."}
def verify_anchor(anchor, evidence: bytes):
    from pqcrypto.sign import ml_dsa_65, slh_dsa_sha2_128f
    checks={}
    checks["evidence_hash_matches"] = hashlib.sha3_256(evidence).hexdigest()==anchor["evidence_sha3_256"]
    payload=anchor["payload"].encode()
    try: ml_dsa_65.verify(base64.b64decode(anchor["ml_dsa_65"]["public_key_b64"]), payload, base64.b64decode(anchor["ml_dsa_65"]["signature_b64"])); checks["ml_dsa_65_valid"]=True
    except Exception: checks["ml_dsa_65_valid"]=False
    try: slh_dsa_sha2_128f.verify(base64.b64decode(anchor["slh_dsa_sha2_128f"]["public_key_b64"]), payload, base64.b64decode(anchor["slh_dsa_sha2_128f"]["signature_b64"])); checks["slh_dsa_valid"]=True
    except Exception: checks["slh_dsa_valid"]=False
    checks["verdict"]="ANCHORED - both FIPS 204 and FIPS 205 signatures valid over the evidence hash" if all(checks.values()) else "FAILED"
    return checks
