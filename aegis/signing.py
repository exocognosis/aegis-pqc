"""Real ML-DSA-65 (FIPS 204) signing for attestation bundles, via pqcrypto.
Standard single-signer ML-DSA only. No threshold design (patent gate).
Keys live outside the repo (default ~/.aegis/aegis.key.json), never committed."""
import os, json, base64
KEY_PATH = os.path.expanduser("~/.aegis/aegis.key.json")
def _load():
    from pqcrypto.sign import ml_dsa_65
    return ml_dsa_65
def ensure_keypair():
    if os.path.exists(KEY_PATH):
        d=json.load(open(KEY_PATH)); return base64.b64decode(d["public_key"]), base64.b64decode(d["secret_key"])
    ml=_load(); pk, sk = ml.keygen()
    os.makedirs(os.path.dirname(KEY_PATH), exist_ok=True)
    json.dump({"algorithm":"ML-DSA-65","public_key":base64.b64encode(bytes(pk)).decode(),
               "secret_key":base64.b64encode(bytes(sk)).decode()}, open(KEY_PATH,"w"))
    os.chmod(KEY_PATH, 0o600)
    return bytes(pk), bytes(sk)
def sign_root(merkle_root_hex):
    if os.environ.get("AEGIS_SIGNER")=="kms":
        from .kms_signer import KMSSigner
        return KMSSigner().sign_root(merkle_root_hex)
    ml=_load(); pk, sk = ensure_keypair()
    sig = ml.sign(sk, merkle_root_hex.encode())
    return {"algorithm":"ML-DSA-65 (FIPS 204)","status":"SIGNED","backend":"local-key-file",
            "public_key_b64":base64.b64encode(pk).decode(),
            "signature_b64":base64.b64encode(bytes(sig)).decode(),
            "signed_payload":merkle_root_hex}
def verify_bundle(bundle):
    try:
        ml=_load(); s=bundle["signature"]
        if s.get("status")!="SIGNED": return False, "bundle is unsigned"
        ml.verify(base64.b64decode(s["public_key_b64"]), bundle["merkle_root"].encode(),
                  base64.b64decode(s["signature_b64"]))
        return True, "ML-DSA-65 signature valid over merkle root "+bundle["merkle_root"][:16]+"..."
    except Exception as e:
        return False, f"verification failed: {type(e).__name__}"
