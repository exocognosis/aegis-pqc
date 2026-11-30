"""Dependency Mapper worker: groups findings into modules, ranks blast radius."""
import os
from collections import defaultdict
def map_dependencies(inventory):
    modules=defaultdict(lambda: {"files":set(),"algorithms":set(),"findings":0,"hndl":0,"max_severity":0})
    for f in inventory["findings"]:
        mod=os.path.dirname(f["file"]) or "(root)"
        m=modules[mod]; m["files"].add(f["file"]); m["algorithms"].add(f["algorithm"])
        m["findings"]+=1; m["hndl"]+= 1 if f["harvest_now_decrypt_later"] else 0
        m["max_severity"]=max(m["max_severity"], f["severity"])
    ranked=sorted(({"module":k,"files":sorted(v["files"]),"algorithms":sorted(v["algorithms"]),
      "findings":v["findings"],"hndl":v["hndl"],"max_severity":v["max_severity"],
      "blast_radius_score": v["findings"]*v["max_severity"] + 10*v["hndl"]} for k,v in modules.items()),
      key=lambda x:-x["blast_radius_score"])
    return {"modules":ranked,"migration_order":[r["module"] for r in ranked],
            "note":"Migrate highest blast radius first, but ship smallest verifiable slice first within each module."}
