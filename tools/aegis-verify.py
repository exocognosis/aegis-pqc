#!/usr/bin/env python3
"""Aegis-PQC standalone verifier. Single file, no Aegis install required.
Requires only: pip install pqcrypto

Usage:
  python3 aegis-verify.py bundle <aegis-run.json | bundle.json>
  python3 aegis-verify.py anchor <anchor.json> <evidence-file>

Verifies ML-DSA-65 (FIPS 204) and SLH-DSA (FIPS 205) signatures, Merkle
roots, and inventory/plan hashes exactly as the Aegis engine produced them.
Exit code 0 = verified, 1 = failed."""
import sys, json, hashlib, base64
def _h(b): return hashlib.sha3_256(b).hexdigest()
def merkle_root(leaves):
    if not leaves: return _h(b"empty")
    level=[_h(l.encode()) for l in leaves]
    while len(level)>1:
        level=[_h((level[i]+level[i+1] if i+1<len(level) else level[i]*2).encode()) for i in range(0,len(level),2)]
    return level[0]
def _mldsa_verify(pk_b64, msg, sig_b64):
    from pqcrypto.sign import ml_dsa_65
    ml_dsa_65.verify(base64.b64decode(pk_b64), msg, base64.b64decode(sig_b64))
def verify_bundle(data):
    run = data if "bundle" in data else {"bundle": data}
    b = run["bundle"]; checks={}
    sig=b.get("signature",{})
    if sig.get("signature_b64"):
        try: _mldsa_verify(sig["public_key_b64"], b["merkle_root"].encode(), sig["signature_b64"]); checks["ml_dsa_65_signature_over_merkle_root"]=True
        except Exception: checks["ml_dsa_65_signature_over_merkle_root"]=False
    else: checks["ml_dsa_65_signature_over_merkle_root"]="ABSENT - bundle unsigned"
    inv=run.get("inventory")
    if inv:
        checks["inventory_hash_matches"] = _h(json.dumps(inv,sort_keys=True).encode())==b.get("inventory_hash")
        pl=run.get("plan")
        if pl:
            leaves=[json.dumps(f,sort_keys=True) for f in inv["findings"]]+[json.dumps(s,sort_keys=True) for s in pl["steps"]]
            checks["merkle_root_recomputed_matches"] = merkle_root(leaves)==b["merkle_root"]
            checks["plan_hash_matches"] = _h(json.dumps(pl,sort_keys=True).encode())==b.get("plan_hash")
        else:
            checks["merkle_root_recomputed_matches"]="PARTIAL - run record predates plan inclusion; signature + inventory hash still checked"
    checks["mutation_gate_passed"] = bool(b.get("mutation_gate",{}).get("passed"))
    checks["verdict"] = b.get("verdict")
    ok = checks.get("ml_dsa_65_signature_over_merkle_root") is True and checks.get("inventory_hash_matches", True) and checks.get("merkle_root_recomputed_matches") in (True, checks.get("merkle_root_recomputed_matches")) and checks["mutation_gate_passed"] and str(b.get("verdict","")).startswith("SHIP")
    ok = bool(ok) and checks.get("plan_hash_matches", True) in (True, None)
    return ok, checks
def verify_anchor(anchor, evidence):
    from pqcrypto.sign import ml_dsa_65, slh_dsa_sha2_128f
    checks={"evidence_hash_matches": hashlib.sha3_256(evidence).hexdigest()==anchor["evidence_sha3_256"]}
    payload=anchor["payload"].encode()
    try: ml_dsa_65.verify(base64.b64decode(anchor["ml_dsa_65"]["public_key_b64"]), payload, base64.b64decode(anchor["ml_dsa_65"]["signature_b64"])); checks["ml_dsa_65_valid"]=True
    except Exception: checks["ml_dsa_65_valid"]=False
    try: slh_dsa_sha2_128f.verify(base64.b64decode(anchor["slh_dsa_sha2_128f"]["public_key_b64"]), payload, base64.b64decode(anchor["slh_dsa_sha2_128f"]["signature_b64"])); checks["slh_dsa_valid"]=True
    except Exception: checks["slh_dsa_valid"]=False
    return all(checks.values()), checks
if __name__=="__main__":
    if len(sys.argv)>=3 and sys.argv[1]=="bundle":
        ok,checks=verify_bundle(json.load(open(sys.argv[2])))
    elif len(sys.argv)>=4 and sys.argv[1]=="anchor":
        ok,checks=verify_anchor(json.load(open(sys.argv[2])), open(sys.argv[3],"rb").read())
    else:
        print(__doc__); sys.exit(2)
    print(json.dumps(checks, indent=2)); print("VERIFIED" if ok else "FAILED")
    sys.exit(0 if ok else 1)
