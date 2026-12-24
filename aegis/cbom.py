"""CBOM generation: a CycloneDX 1.6 cryptographic bill of materials (valid against the schema vendored in core/schemas).
Every crypto asset the scanner found, grouped as an asset with its classical algorithm, the NIST standard it transitions
to under the scan's policy profile, its risk axes, and every location. Aegis's own fields are `aegis:*` properties, the
extension point CycloneDX provides; `summary(cbom)` counts them for the dashboard and is not part of the document."""
import datetime
from . import __version__, policy_profile
from .findings import ranked
from .standards import registry, select
# Rule -> CycloneDX primitive (the same table as core/crates/aegis-export). A rule that covers more than one primitive
# (RSA signs and encrypts) is "other": the scan does not say which one a location is.
PRIMITIVES={"ED25519":"signature","JWT_CLASSICAL":"signature","ECDH_X25519":"key-agree","SHA1_MD5":"hash","AES_WEAK_ECB":"block-cipher"}
def _crypto_properties(rules):
    rule=next(iter(rules)) if len(rules)==1 else ""
    if rule=="TLS_CLASSICAL": return {"assetType":"protocol","protocolProperties":{"type":"tls"}}
    if rule=="X509": return {"assetType":"certificate"}
    return {"assetType":"algorithm","algorithmProperties":{"primitive":PRIMITIVES.get(rule,"other")}}
def _split(loc):
    path, _, line = loc.rpartition(":")
    return {"location": path, "line": int(line)}
def locations(component):
    """The component's occurrences as "file:line"."""
    return [f"{o['location']}:{o['line']}" for o in component["evidence"]["occurrences"]]
def properties(component): return {p["name"]: p["value"] for p in component["properties"]}
def summary(cbom):
    axes=[properties(c)["aegis:risk-axes"] for c in cbom["components"]]
    return {"assets":len(axes),"locations":sum(len(c["evidence"]["occurrences"]) for c in cbom["components"]),
            "hndl_assets":sum("HNDL" in a for a in axes),"tnfl_assets":sum("TNFL" in a for a in axes)}
def build_cbom(inventory, name="estate"):
    profile=policy_profile.of(inventory); standards=registry(profile)
    groups={}
    for f in ranked(inventory["findings"]):  # confirmed, non-test findings only (needs-review stays in the inventory)
        g=groups.setdefault(f["algorithm"], {"category":f["category"],"rules":set(),
            "locations":[],"hndl":False,"tnfl":False,"tnfl_long_lived":False,"replacement":f["replacement"]})
        loc=f"{f['file']}:{f['line']}"
        if loc not in g["locations"]: g["locations"].append(loc)
        g["rules"].add(f["rule"])
        g["hndl"] |= f["harvest_now_decrypt_later"]
        g["tnfl"] |= f.get("trust_now_forge_later", False)
        g["tnfl_long_lived"] |= f.get("tnfl_horizon")=="long-lived"
    components=[]
    for alg,g in sorted(groups.items()):
        surface="key-agreement" if ("ECDH" in alg or "X25519" in alg) else "signature"
        std=select(surface, "long-lived" if g["tnfl_long_lived"] else "standard", profile)
        fips=next(k for k,v in standards.items() if v==std)
        axes=[a for a,c in (("HNDL",g["hndl"]),("TNFL-long-lived" if g["tnfl_long_lived"] else "TNFL",g["tnfl"])) if c]
        components.append({"type":"cryptographic-asset","name":alg,"bom-ref":f"cbom:{alg}",
          "cryptoProperties":_crypto_properties(g["rules"]),
          "properties":[
            {"name":"aegis:category","value":g["category"]},
            {"name":"aegis:rule","value":",".join(sorted(g["rules"]))},
            {"name":"aegis:transition-target","value":g["replacement"]},
            {"name":"aegis:standard","value":f"{std['algorithm']} ({fips})"},
            {"name":"aegis:risk-axes","value":",".join(axes) or "none"},
            {"name":"aegis:status","value":"classical - migration required"}],
          "evidence":{"occurrences":[_split(x) for x in g["locations"]]}})
    skipped=inventory.get("files_not_scanned")  # absent from older inventories: say nothing rather than zero
    unread=[] if skipped is None else [{"name":"aegis:files-not-scanned","value":str(skipped["total"])}]
    if skipped and skipped["by_extension"]:
        unread.append({"name":"aegis:files-not-scanned-extensions",
                       "value":",".join(f"{ext}={n}" for ext,n in skipped["by_extension"].items())})
    return {"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
      "metadata":{"timestamp":datetime.datetime.now(datetime.timezone.utc).isoformat(),
                  "tools":{"components":[{"type":"application","name":"aegis-pqc","version":__version__}]},
                  "component":{"type":"application","name":name,"bom-ref":"root"},
                  "properties":[{"name":"aegis:policy-profile","value":profile},*unread]},
      "components":components}
DT_GROUP="aegis-crypto-asset"
def for_dependency_track(cbom):
    """The same assets in a shape Dependency-Track 4.x ingests. Its server has no `cryptographic-asset` component type:
    it answers 200 to such an upload and then fails the whole BOM while processing it. Each asset becomes a `data`
    component in the group DT_GROUP (so a policy can match it by coordinates), with its locations and CycloneDX asset
    type as properties. Use the real CBOM everywhere else."""
    out={**cbom, "components":[]}
    for c in cbom["components"]:
        sites=locations(c); cp=c["cryptoProperties"]
        kind=cp.get("algorithmProperties",{}).get("primitive") or cp["assetType"]
        out["components"].append({"type":"data","group":DT_GROUP,"name":c["name"],"version":"classical","bom-ref":c["bom-ref"],
            "description":f"{len(sites)} location(s): "+", ".join(sites[:20])+(" ..." if len(sites)>20 else ""),
            "properties":[*c["properties"],{"name":"aegis:primitive","value":kind},{"name":"aegis:locations","value":str(len(sites))}]})
    out["dependencies"]=[{"ref":"root","dependsOn":[c["bom-ref"] for c in out["components"]]}]
    return out
