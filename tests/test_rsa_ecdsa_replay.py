"""Zero-spend replays of the RSA/ECDSA staged fixtures under pilot-v6 (design 2026-12-11, section 10).

Two SHIP fixtures (rsa_token, ecdsa_receipt) replay the reference answers recorded in _qualify_helpers.reference_script
and must ship staged with every mutant killed; three HOLD fixtures must stop at the eligibility precondition before
any model call. All five are replay-only (expected.json "qualification": false): qualification-v2 does not stage
these policies, so aegis.qualify.discover skips them."""
import json
import os
import shutil
import subprocess
import sys

import pytest

import test_remediate as tr
from _qualify_helpers import reference_script

from aegis import holds, rollout_helper
from aegis.qualify import DEFAULT_FIXTURES, discover, load_expectation
from aegis.remediate import rollout_record as rr
from aegis.remediate import rollout_shape, wire_contract
from aegis.remediate.workitems import policy_by_id, policy_sha3

pytest.importorskip("pqcrypto.sign.ml_dsa_65")

RSA_ID = "RSA -> HYBRID-RSA-MLDSA65"
ECDSA_ID = "ECDSA -> HYBRID-ECDSA-MLDSA65"
SHIP = [("rsa_token", RSA_ID, "tokens", "TokenVerifier.verify", "token"),
        ("ecdsa_receipt", ECDSA_ID, "receipts", "ReceiptVerifier.verify", "receipt")]
HOLD = [("rsa_oaep_box", "non_signature"), ("jwt_rs256", "external_format"), ("rsa_prehashed", "prehashed")]


def _root(name):
    return os.path.join(tr.FIX, name)


def _pytest(tree, *args):
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *args], cwd=tree,
                       capture_output=True, text=True, timeout=600)
    return r.returncode == 0


# ---------------------------------------------------------------- qualification discovery

def test_discover_skips_replay_only_fixtures(tmp_path):
    for name, extra in (("kept", {}), ("replay_only", {"qualification": False}), ("plain", None)):
        (tmp_path / name / "before").mkdir(parents=True)
        if extra is not None:
            (tmp_path / name / "expected.json").write_text(json.dumps({"outcome": "SHIP", **extra}))
    assert [n for n, _ in discover(str(tmp_path))] == ["kept", "plain"]
    names = {n for n, _ in discover(DEFAULT_FIXTURES)}
    for name in [n for n, *_ in SHIP] + [n for n, _ in HOLD]:
        assert load_expectation(os.path.join(_root(name), "before"))["qualification"] is False
        assert name not in names


# ---------------------------------------------------------------- SHIP fixtures

@pytest.mark.parametrize("name,pid,pkg,_fn,_word", SHIP)
def test_ship_fixture_is_well_formed(name, pid, pkg, _fn, _word, tmp_path):
    """What test_qualify's well-formedness check gives qualification fixtures: one staged item of the policy, green
    baseline, unchanged tests, the pristine helper where Aegis installs it, and reference plus hidden acceptance
    tests that pass on after/ and fail on before/."""
    (w,) = tr.items_for(name)
    assert (w.policy.id, w.directory) == (pid, pkg)
    root = _root(name)
    b_tests = {k: v for k, v in tr.tree_files(os.path.join(root, "before")).items() if tr.patcher.is_test_path(k)}
    a_files = tr.tree_files(os.path.join(root, "after"))
    assert b_tests == {k: v for k, v in a_files.items() if tr.patcher.is_test_path(k)}
    assert sorted(k for k in a_files if os.path.basename(k) == rollout_helper.FILENAME) == \
        [f"{pkg}/{rollout_helper.FILENAME}"]
    assert a_files[f"{pkg}/{rollout_helper.FILENAME}"] == rollout_helper.source()
    for side in ("before", "after"):
        tree = tmp_path / side
        shutil.copytree(os.path.join(root, side), tree, ignore=shutil.ignore_patterns("__pycache__"))
        assert _pytest(tree, "tests"), f"existing tests must pass on {side}/"
        shutil.copy(os.path.join(root, "reference_tests.py"), tree / "tests" / "test_pqc_reference.py")
        shutil.copytree(os.path.join(root, "acceptance"), tree / "_acc")
        expect = side == "after"
        assert _pytest(tree, "tests/test_pqc_reference.py") is expect, side
        assert _pytest(tree, "_acc") is expect, side


def _ship(tmp_path, name, pid, pkg, aegis_home):
    from aegis.signing import verify_bundle
    (w,) = tr.items_for(name)
    rec, port = tr.run(tmp_path, name, reference_script(name), attempts=2)
    (it,) = rec["items"]
    assert rec["baseline_tests_pass"] and it["verdict"] == "SHIP", it["transitions"]
    assert it["policy"] == pid and [c["op"] for c in port.calls] == ["propose_patch", "propose_tests", "describe_change"]
    g = it["gate"]
    assert g["passed"] and g["total_mutants"] == g["killed"] == len(it["mutants"]) > 0
    assert not g.get("equivalent_mutants")
    assert {"pin-mode", "drop-pqc-sign", "strip-pqc-verify"} <= set(g["operators"])
    ok, msg = verify_bundle(it["bundle"], [aegis_home["bundle"]])
    assert ok, msg
    helper_rel = f"{pkg}/{rollout_helper.FILENAME}"
    assert it["rollout"] == rr.record("staged", helper_rel, pid)
    assert it["rollout"]["helper"]["version"] == "2" and it["bundle"]["rollout"] == it["rollout"]
    record = json.loads((tmp_path / "out" / "tree" / ".aegis" / "attestations" / f"{w.id}.json").read_text())
    assert record["bundle"]["eligibility"]["policy"]["sha3"] == policy_sha3(policy_by_id(pid), "Python", "staged")
    assert record["policy_definition"]["rollout"] == "staged"
    return it


def test_rsa_token_ships_staged(tmp_path, aegis_home):
    it = _ship(tmp_path, "rsa_token", RSA_ID, "tokens", aegis_home)
    assert it["gate"]["total_mutants"] == 14


def test_ecdsa_receipt_ships_staged(tmp_path, aegis_home):
    it = _ship(tmp_path, "ecdsa_receipt", ECDSA_ID, "receipts", aegis_home)
    assert it["gate"]["total_mutants"] == 14


@pytest.mark.parametrize("name,pid,pkg,fn,word", SHIP)
def test_rollout_shape_and_wire_contract_see_rsa_ecdsa(name, pid, pkg, fn, word, tmp_path):
    from aegis.remediate.orchestrator import _migrated
    from aegis.scanner import scan_path
    before, after = os.path.join(_root(name), "before"), os.path.join(_root(name), "after")
    inv = scan_path(before)
    (w,) = tr.items_for(name)
    migrated = _migrated(before, w, inv)
    assert fn in migrated[f"{pkg}/service.py"]
    helper_rel = f"{pkg}/{rollout_helper.FILENAME}"
    assert rollout_shape.check(before, after, helper_rel, migrated) == []
    assert wire_contract.check(before, after) == []
    # The verifier calls its classical check directly instead of going through the helper.
    variant = tmp_path / "variant"
    shutil.copytree(after, variant, ignore=shutil.ignore_patterns("__pycache__"))
    svc = variant / pkg / "service.py"
    src = svc.read_text()
    call = src[src.index(f"        return rollout.verify(rollout.mode(), {word}, signature"):]
    call = call[:call.index(")\n") + 2]
    svc.write_text(src.replace(call, f"        return verify_classical(signature, {word})\n"))
    problems = rollout_shape.check(before, str(variant), helper_rel, migrated)
    assert any((p.file, p.function, p.reason) == (f"{pkg}/service.py", fn, "missing helper verify call")
               for p in problems), problems
    assert rollout_shape.hold_reason(problems).startswith("rollout shape: ")


# ---------------------------------------------------------------- HOLD fixtures

def _holds_before_any_model_call(name, flag, tmp_path):
    assert load_expectation(os.path.join(_root(name), "before"))["outcome"] == "HOLD"
    rec, port = tr.run(tmp_path, name, [])
    assert port.calls == []
    assert rec["baseline_tests_pass"]
    (it,) = rec["items"]
    assert it["policy"] == RSA_ID
    v = it["verdict"]
    assert v.startswith("HOLD - precondition failed") and f"context {flag}" in v, v
    assert holds.hold_action(v)["action"] == "stop"
    (esc,) = [json.loads(line) for line in (tmp_path / "out" / "escalations.jsonl").read_text().splitlines()]
    assert esc["work_item"] == it["id"] and esc["action"] == "stop"


def test_rsa_oaep_box_holds_non_signature(tmp_path):
    _holds_before_any_model_call("rsa_oaep_box", "non_signature", tmp_path)


def test_jwt_rs256_holds_external_format(tmp_path):
    _holds_before_any_model_call("jwt_rs256", "external_format", tmp_path)


def test_rsa_prehashed_holds_prehashed(tmp_path):
    _holds_before_any_model_call("rsa_prehashed", "prehashed", tmp_path)
