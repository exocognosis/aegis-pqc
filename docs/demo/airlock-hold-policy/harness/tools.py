"""Read-only Aegis MCP tools for the agent: the same AegisTools methods `aegis mcp` serves.
qualify_patch is deliberately absent: submissions go through submit.py so every attempt is logged.
Usage: venv/bin/python tools.py <run-dir> <preflight|scan|plan|context|explain_hold> '<json args>'"""
import json, os, sys
run, tool = sys.argv[1], sys.argv[2]
args = json.loads(sys.argv[3]) if len(sys.argv) > 3 else {}
if tool not in ("preflight", "scan", "plan", "context", "explain_hold"):
    sys.exit(f"tool {tool!r} not available here (read-only: preflight, scan, plan, context, explain_hold)")
from aegis.mcp_server import AegisTools
out = getattr(AegisTools(os.path.join(run, "ws")), tool)(**args)
log = os.path.join(run, "tool-calls.jsonl")
with open(log, "a") as f:
    f.write(json.dumps({"tool": tool, "args": args}) + "\n")
print(json.dumps(out, indent=1))
