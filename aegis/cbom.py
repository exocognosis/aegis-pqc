"""CBOM generation: a CycloneDX-format cryptographic bill of materials.
Every crypto asset the scanner found, grouped as an asset with its classical
algorithm, the NIST standard it transitions to, its risk axes, and every
location. This is the inventory the PQC Topology model consumes: assets are
the nodes' crypto, and the transition order ranks them."""
import datetime
from .standards import select
def build_cbom(inventory, name="estate"):
    groups={}
    for f in inventory["findings"]:
        g=groups.setdefault(f["algorithm"], {"algorithm":f["algorithm"],"category":f["category"],
            "locations":[],"hndl":False,"tnfl":False,"tnfl_long_lived":False,"replacement":f["replacement"]})
        g["locations"].append(f"{f['file']}:{f['line']}")
        g["hndl"] |= f["harvest_now_decrypt_later"]
        g["tnfl"] |= f.get("trust_now_forge_later", False)
        g["tnfl_long_lived"] |= f.get("tnfl_horizon")=="long-lived"
    components=[]
    for alg,g in sorted(groups.items()):
        surface="key-agreement" if ("ECDH" in alg or "X25519" in alg) else "signature"
        std=select(surface, "long-lived" if g["tnfl_long_lived"] else "standard")
        fips=[k for k,v in __import__("aegis.standards",fromlist=["STANDARDS"]).STANDARDS.items() if v is std][0]
        components.append({"type":"cryptographic-asset","name":alg,"bom-ref":f"cbom:{alg}",
          "cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":g["category"],
            "executionEnvironment":"software"},"oid":""},
          "properties":[
            {"name":"aegis:transition-target","value":g["replacement"]},
            {"name":"aegis:standard","value":f"{std['algorithm']} ({fips})"},
            {"name":"aegis:risk-axes","value":",".join([a for a,c in (("HNDL",g["hndl"]),("TNFL-long-lived" if g["tnfl_long_lived"] else "TNFL",g["tnfl"])) if c]) or "none"},
            {"name":"aegis:status","value":"classical - migration required"}],
          "evidence":{"locations":g["locations"]}})
    return {"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
      "metadata":{"timestamp":datetime.datetime.now(datetime.timezone.utc).isoformat(),
                  "component":{"type":"application","name":name,"bom-ref":"root"}},
      "components":components,
      "summary":{"assets":len(components),"locations":sum(len(c["evidence"]["locations"]) for c in components),
                 "hndl_assets":sum(1 for c in components if "HNDL" in c["properties"][2]["value"]),
                 "tnfl_assets":sum(1 for c in components if "TNFL" in c["properties"][2]["value"])}}
