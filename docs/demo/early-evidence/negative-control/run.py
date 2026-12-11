"""Negative control for the mutation gate: a correct patch paired with weak tests must not SHIP.

Runs the real orchestrator in the Docker sandbox on the `wrapper` fixture with a scripted (recorded) model, so no
model is called and nothing is spent. Two scenarios:

  weak-tests-hold:   the correct hybrid patch, then the same weak test file on every test attempt (3 attempts).
                     Expected: HOLD with surviving mutants, no bundle, pristine tree restored.
  weak-then-strong:  the correct patch, weak tests first, then strong tests after the gate feeds survivors back.
                     Expected: SHIP on the 2nd test attempt with 0 survivors.

Usage (from the repository root, with the Python sandbox image built: `aegis sandbox build`):
  python docs/demo/early-evidence/negative-control/run.py <out-dir>
"""
import json
import os
import sys
import tempfile

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", ".."))
sys.path[:0] = [ROOT, os.path.join(ROOT, "tests")]

from test_remediate import FIX, WRAPPER_STRONG, WRAPPER_WEAK, good_script, make_test_proposal  # noqa: E402

from aegis.inference.adapters import RecordedPort  # noqa: E402
from aegis.remediate.orchestrator import Budgets, Orchestrator  # noqa: E402
from aegis.sandbox import SandboxRunner  # noqa: E402


def scenario(name, script, out):
    port = RecordedPort(script)
    o = Orchestrator(port, SandboxRunner(backend="docker", image=os.environ.get("AEGIS_SANDBOX_IMAGE", "aegis-sandbox-python:local")),
                     Budgets(patch_attempts=1, test_attempts=3), rollout="cutover")
    rec = o.run(os.path.join(FIX, "wrapper", "before"), os.path.join(out, name))
    (it,) = rec["items"]
    g = it.get("gate") or {}
    return {"scenario": name, "verdict": it["verdict"], "state": it["state"], "test_attempts": it["test_attempts"],
            "mutants_generated": len(it["mutants"]),
            "survivors": [{"id": s["id"], "operator": {m["id"]: m["operator"] for m in it["mutants"]}.get(s["id"]),
                           "path": s["path"], "line": s["line"], "description": s["description"]} for s in it["survivors"] or []],
            "gate": {k: g.get(k) for k in ("killed", "total_mutants", "operators")} if g else None,
            "bundle_signed": it.get("bundle") is not None,
            "states": [t["state"] for t in it["transitions"]], "sandbox": rec.get("sandbox")}


def main(out):
    os.makedirs(out, exist_ok=True)
    with tempfile.TemporaryDirectory() as home:  # throwaway signing key: never the operator's
        os.environ["AEGIS_HOME"] = home
        os.environ.pop("AEGIS_SIGNER", None)
        from aegis.signing import keygen
        keygen()
        w, p = good_script("wrapper")
        weak, strong = make_test_proposal(w.id, WRAPPER_WEAK), make_test_proposal(w.id, WRAPPER_STRONG)
        results = [scenario("weak-tests-hold", [p, weak, weak, weak], out),
                   scenario("weak-then-strong", [p, weak, strong], out)]
    with open(os.path.join(out, "results.json"), "w") as fh:
        json.dump(results, fh, indent=2)
    for r in results:
        print(f"{r['scenario']}: {r['verdict'][:160]}  (test attempts {r['test_attempts']}, survivors {len(r['survivors'])}, signed bundle {r['bundle_signed']})")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "negative-control-out")
