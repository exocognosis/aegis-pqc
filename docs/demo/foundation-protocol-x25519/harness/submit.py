"""Submit an agent's submission.json through AegisTools.qualify_patch (what `aegis_qualify_patch` serves).
The submission is passed as written; this script adds nothing but the agent label. Each call is one attempt from
Aegis's per-item budget (kept in $AEGIS_HOME, 4 attempts); every result is kept as result-<n>.json, and the exact
submission as submission-<n>.json.
Usage: venv/bin/python submit.py <run-dir> <submission.json> <agent-label>"""
import json, os, sys, time
run, sub_path, agent = sys.argv[1:4]
sub = json.load(open(sub_path))
from aegis.mcp_server import AegisTools
t0 = time.time()
res = AegisTools(os.path.join(run, "ws")).qualify_patch(**sub, agent=agent)
res["wall_seconds"] = round(time.time() - t0)
n = len([p for p in os.listdir(run) if p.startswith("result-")]) + 1
json.dump(res, open(os.path.join(run, f"result-{n}.json"), "w"), indent=1)
json.dump(sub, open(os.path.join(run, f"submission-{n}.json"), "w"), indent=1)
print(json.dumps(res, indent=1)[:6000])
