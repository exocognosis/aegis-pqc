"""The guides' code samples run: blocks marked `<!-- test: name -->` in docs/STAGED-ROLLOUT-GUIDE.md and
docs/ENTERPRISE-INTEGRATIONS.md are extracted and executed or checked here, and the size tables are recomputed."""
import base64
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
ROLLOUT = (ROOT / "docs" / "STAGED-ROLLOUT-GUIDE.md").read_text()
ENTERPRISE = (ROOT / "docs" / "ENTERPRISE-INTEGRATIONS.md").read_text()
needs_jq = pytest.mark.skipif(not (shutil.which("jq") and shutil.which("bash")), reason="jq or bash not installed")


def block(doc, name):
    m = re.search(rf"<!-- test: {re.escape(name)} -->\n```\w+\n(.*?)\n```", doc, re.S)
    assert m, f"no block marked {name}"
    return m.group(1) + "\n"


def _env(tmp_path, **extra):
    """An environment where `aegis` and `python3` are this checkout and this interpreter."""
    bin_ = tmp_path / "bin"
    bin_.mkdir(exist_ok=True)
    # `python3 -I` ignores PYTHONPATH, so an uninstalled checkout (CI) is appended to sys.path instead; the working
    # directory stays off it, which is what the guide's `-I` is for.
    isolated = (f'if [ "$1" = -I ] && [ "$2" = -c ]; then exec "{sys.executable}" -I -c '
                f'"import sys; sys.path.append(\'{ROOT}\'); $3"; fi\n')
    for name, line in (("aegis", f'exec "{sys.executable}" -m aegis "$@"'),
                       ("python3", isolated + f'exec "{sys.executable}" "$@"')):
        (bin_ / name).write_text(f"#!/bin/sh\n{line}\n")
        (bin_ / name).chmod(0o755)
    return {**os.environ, "PATH": f"{bin_}{os.pathsep}{os.environ['PATH']}", "PYTHONPATH": str(ROOT), **extra}


def _bash(script, cwd, env, *args):
    return subprocess.run(["bash", "-c", script, "guide", *args], cwd=cwd, env=env, capture_output=True, text=True)


def test_rollout_phases_script_runs():
    r = subprocess.run([sys.executable, "-c", block(ROLLOUT, "phases")], cwd=ROOT, capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


@pytest.mark.skipif(not shutil.which("bash"), reason="bash not installed")
def test_require_rollout_command_verifies_the_published_bundle(tmp_path):
    cmd = block(ROLLOUT, "require-rollout")
    r = _bash(cmd, ROOT, _env(tmp_path))
    assert r.returncode == 0 and r.stdout.rstrip().endswith("VERIFIED"), r.stdout + r.stderr
    assert _bash(cmd.replace("--require-rollout staged", "--require-rollout cutover"), ROOT, _env(tmp_path)).returncode == 1


def test_rollout_sizes_are_the_real_ones():
    from aegis.levels import LEVELS
    for level, bold in (("L3", True), ("L5", False)):
        half = 64 + LEVELS[level]["dsa_sig"]
        wire = half + len(b"AEGIS-HYBRID-2") + 2
        b64url, hexa = len(base64.urlsafe_b64encode(bytes(wire)).rstrip(b"=")), 2 * wire
        for n in (half, wire, b64url, hexa, LEVELS[level]["dsa_pk"]):
            assert f"{n:,} " in ROLLOUT, (level, n)
        for col in (f"VARBINARY({wire})", f"VARCHAR({b64url})", f"VARCHAR({len(base64.b64encode(bytes(wire)))})", f"VARCHAR({hexa})"):
            assert col in ROLLOUT, col


@pytest.mark.skipif(not shutil.which("bash"), reason="bash not installed")
def test_cbom_commands_write_both_files(tmp_path):
    repo = tmp_path / "repo"
    shutil.copytree(ROOT / "examples" / "vuln-sample", repo)
    r = _bash("set -e\n" + block(ENTERPRISE, "cbom"), repo, _env(tmp_path))
    assert r.returncode == 0, r.stdout + r.stderr
    types = [{c["type"] for c in json.loads((repo / f).read_text())["components"]} for f in ("cbom.json", "cbom.dt.json")]
    assert types == [{"cryptographic-asset"}, {"data"}]


def _run_record(tmp_path, tree=None):
    from aegis.attest import bundle
    from aegis.planner import plan
    from aegis.scanner import scan_path
    inv = scan_path(str(ROOT / "examples" / "py-token-service"))
    gate = {"total_mutants": 3, "killed": 3, "kill_rate": 1.0, "required_kill_rate": 1.0, "passed": True}
    from aegis.remediate.orchestrator import tree_sha3
    subject = {"repo": "r", "work_item": "wi-1", "base": {"git_commit": "a" * 40, "tree_sha3": "0" * 64},
               "head": {"tree_sha3": tree_sha3(str(tree))}} if tree else None
    b = bundle(inv, plan(inv), gate, subject=subject, policy_parameters={"used": ["ML-DSA-65"], "violations": [], "hybrid": True})
    assert b["verdict"] == "SHIP"
    p = tmp_path / "run.json"
    p.write_text(json.dumps({"bundle": b}))
    return p


@needs_jq
def test_evidence_script_accepts_only_pinned_untouched_evidence(tmp_path, aegis_home):
    env = _env(tmp_path, AEGIS_TRUSTED_KEYS=aegis_home["bundle"])
    repo = tmp_path / "checkout"
    (repo / ".git").mkdir(parents=True)
    (repo / "app.py").write_text("x = 1\n")
    r = _bash("set -e\n" + block(ENTERPRISE, "export-dsse").replace("<run-record.json>", str(_run_record(tmp_path, repo))), repo, env)
    assert r.returncode == 0 and aegis_home["bundle"] in r.stdout, r.stdout + r.stderr
    envelope = repo / ".aegis" / "evidence" / "run.dsse.json"
    script = block(ENTERPRISE, "verify-evidence")
    ok = _bash(script, repo, env, str(envelope))
    assert ok.returncode == 0 and "evidence accepted" in ok.stdout, ok.stdout + ok.stderr

    two = {**env, "AEGIS_TRUSTED_KEYS": "0" * 64 + "," + aegis_home["bundle"]}
    assert _bash(script, repo, two, str(envelope)).returncode == 0
    assert _bash(script, repo, {**env, "AEGIS_TRUSTED_KEYS": "0" * 64}, str(envelope)).returncode != 0
    assert _bash(script, repo, {k: v for k, v in env.items() if k != "AEGIS_TRUSTED_KEYS"}, str(envelope)).returncode != 0
    assert _bash(script, repo, {**env, "AEGIS_POLICY": "cnsa-2.0"}, str(envelope)).returncode != 0
    # Replay: the same valid envelope on a tree it was not made for, then evidence that names no tree at all.
    (repo / "app.py").write_text("x = 2\n")
    replay = _bash(script, repo, env, str(envelope))
    assert replay.returncode != 0 and "evidence is for tree" in replay.stderr
    (repo / "app.py").write_text("x = 1\n")
    assert _bash(script, repo, env, str(envelope)).returncode == 0
    from aegis.dsse import envelope as wrap
    bare = tmp_path / "bare.json"
    bare.write_text(json.dumps(wrap(json.loads(_run_record(tmp_path).read_text()))))
    unbound = _bash(script, repo, env, str(bare))
    assert unbound.returncode != 0 and "evidence is for tree" in unbound.stderr
    # A module planted in the checkout must not run.
    (repo / "aegis.py").write_text("print('planted')\n")
    assert "planted" not in _bash(script, repo, {**env, "PYTHONPATH": ""}, str(envelope)).stderr
    (repo / "aegis.py").unlink()
    doc = json.loads(envelope.read_text())
    st = json.loads(base64.b64decode(doc["payload"]))
    st["predicate"]["mutation_gate"]["killed"] = 2
    envelope.write_text(json.dumps({**doc, "payload": base64.b64encode(json.dumps(st).encode()).decode()}))
    assert _bash(script, repo, env, str(envelope)).returncode != 0


def test_workflow_pins_every_action_and_uses_the_real_predicate_type():
    from aegis.dsse import PREDICATE_TYPE
    wf = block(ENTERPRISE, "workflow")
    uses = re.findall(r"uses: (\S+)", wf)
    assert uses and all(re.search(r"@[0-9a-f]{40}$", u) for u in uses)
    assert PREDICATE_TYPE in wf and ENTERPRISE.count(PREDICATE_TYPE) == 2


def test_iam_policies_match_the_calls_aegis_makes():
    signer = json.loads(block(ENTERPRISE, "iam-signer"))
    assert {s["Action"] for s in signer["Statement"]} == {"kms:GetPublicKey", "kms:Sign"}
    assert all("*" not in s["Resource"] for s in signer["Statement"])
    from aegis.kms_signer import KMSSigner, KMSTransportFake
    calls = []

    class Spy(KMSTransportFake):
        def sign(self, **kw):
            calls.append(("sign", kw["SigningAlgorithm"], kw["MessageType"], len(kw["Message"])))
            return super().sign(**kw)

        def get_public_key(self, **kw):
            calls.append(("get_public_key",))
            return super().get_public_key(**kw)
    KMSSigner("k", transport=Spy()).sign_message(b"AEGIS-BUNDLE-v1\n" + b"0" * 64)
    cond = signer["Statement"][1]["Condition"]["StringEquals"]
    assert calls == [("get_public_key",), ("sign", cond["kms:SigningAlgorithm"], cond["kms:MessageType"], 80)]
    trust = json.loads(block(ENTERPRISE, "iam-trust"))["Statement"][0]
    assert "*" not in json.dumps(trust["Condition"])


def test_readme_links_both_guides():
    readme = (ROOT / "README.md").read_text()
    assert "docs/STAGED-ROLLOUT-GUIDE.md" in readme and "docs/ENTERPRISE-INTEGRATIONS.md" in readme
