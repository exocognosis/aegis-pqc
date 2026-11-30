import hashlib, json
def _h(b): return hashlib.sha3_256(b).hexdigest()
def merkle_root(leaves):
    if not leaves: return _h(b"empty")
    level=[_h(l.encode()) for l in leaves]
    while len(level)>1:
        level=[_h((level[i]+level[i+1] if i+1<len(level) else level[i]*2).encode()) for i in range(0,len(level),2)]
    return level[0]
def bundle(inventory, plan, mutation_result):
    leaves=[json.dumps(f,sort_keys=True) for f in inventory["findings"]]+[json.dumps(s,sort_keys=True) for s in plan["steps"]]
    root=merkle_root(leaves)
    try:
        from .signing import sign_root
        sig=sign_root(root)
    except Exception as e:
        sig={"algorithm":"ML-DSA-65 (FIPS 204)","status":f"UNSIGNED - signer unavailable ({type(e).__name__})","note":"Run with the project venv (pqcrypto installed) to sign."}
    return {"bundle_version":"0.4","merkle_root":root,
      "standards_coverage":{"FIPS 203":"ML-KEM-768 key establishment","FIPS 204":"ML-DSA-65 signatures + bundle signing","FIPS 205":"SLH-DSA-SHA2-128f long-lived anchors (see aegis reanchor)"},"leaf_count":len(leaves),
      "plan_hash":_h(json.dumps(plan,sort_keys=True).encode()),
      "inventory_hash":_h(json.dumps(inventory,sort_keys=True).encode()),
      "mutation_gate":mutation_result,
      "signature":sig,
      "verdict":"SHIP" if mutation_result.get("passed") else "HOLD - mutation gate not passed"}
