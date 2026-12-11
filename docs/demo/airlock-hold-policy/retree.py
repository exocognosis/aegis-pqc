"""Rebuild the signed base and head trees from public inputs and print their Aegis tree_sha3.
Usage (from a checkout of aegis-pqc at the run's commit, with Aegis importable):
  python docs/demo/airlock-hold-policy/retree.py <empty-work-dir>"""
import json, os, shutil, subprocess, sys
from aegis.remediate.orchestrator import tree_sha3

here = os.path.dirname(os.path.abspath(__file__))
work = os.path.abspath(sys.argv[1])
base, head = os.path.join(work, "base"), os.path.join(work, "head")
subprocess.run(["git", "clone", "-q", "https://github.com/sneg55/airlock", base], check=True)
subprocess.run(["git", "-C", base, "checkout", "-q", "4663d54cbfa1fdd66305313e198e76b8de974d92"], check=True)
shutil.copytree(base, head)
sub = json.load(open(os.path.join(here, "submission-1.json")))
import aegis
shutil.copy(os.path.join(os.path.dirname(aegis.__file__), "data", "aegis_pqc_rollout.py"),
            os.path.join(head, "src", "checkpoint", "aegis_pqc_rollout.py"))
subprocess.run(["git", "-C", head, "apply", "-"], input=sub["diff"].encode(), check=True)
for f in sub["test_files"]:
    with open(os.path.join(head, f["path"]), "w", encoding="utf-8") as fh:
        fh.write(f["content"])
print("base", tree_sha3(base))
print("head", tree_sha3(head))
