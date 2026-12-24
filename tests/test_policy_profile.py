"""--policy nist-default | cnsa-2.0: scan flags, plan targets, signed binding and --require-policy (adversarial)."""
import importlib.util
import json
import os
import subprocess
import sys

import pytest

from aegis import attest, cli, keystore, levels, policy_profile, runrecord, signing
from aegis.attest import bundle, signing_message
from aegis.planner import plan
from aegis.policy_profile import CNSA2, DEFAULT, PROFILES
from aegis.scanner import scan_path
from aegis.signing import verify_bundle

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLE = os.path.join(ROOT, "examples", "vuln-sample")
GATE = {"passed": True, "killed": 3, "total_mutants": 3}
L5_OUT = {"used": ["ML-DSA-87"], "violations": [], "hybrid": True}
L3_OUT = policy_profile.record(["ML-DSA-65"], CNSA2, True)


def _verifier():
    spec = importlib.util.spec_from_file_location("aegis_verify", os.path.join(ROOT, "tools", "aegis-verify.py"))
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m


@pytest.fixture(scope="module")
def key87(aegis_home):
    try:
        return signing.keygen("ML-DSA-87")
    except FileExistsError:
        return keystore.load(signing.KEY_FILES["ML-DSA-87"])["key_id"]


def _signed(policy=CNSA2, params=L5_OUT, **edits):
    inv = scan_path(SAMPLE, policy=policy)
    b = bundle(inv, plan(inv), GATE, policy=policy, policy_parameters=params)
    return b if not edits else _resign({**b, **edits})


def _resign(b, algorithm="ML-DSA-87"):
    """What a dishonest (or careless) holder of a trusted key could sign: any body, with a valid signature."""
    body = {k: v for k, v in b.items() if k != "signature"}
    return {**body, "signature": signing.sign_message(signing_message(body), algorithm=algorithm)}


def _cli(tmp_path, record, *args):
    p = tmp_path / "rec.json"; p.write_text(json.dumps(record))
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "aegis-verify.py"), "bundle", str(p), *args],
                       capture_output=True, text=True)
    return r.returncode, r.stdout


# ---------------------------------------------------------------- tables
def test_verifier_and_engine_tables_agree():
    v = _verifier()
    assert {k: sorted(p["allowed"]) for k, p in v.POLICY_PROFILES.items()} == \
        {k: sorted(p["allowed"]) for k, p in PROFILES.items()}
    assert v.POLICY_PROFILES[CNSA2]["levels"] == (PROFILES[CNSA2]["security_level"],)
    assert v.SIGNER_BY_PK_LEN == signing._BY_PK_LEN


def test_profiles_match_levels_and_the_core_mode_matrix():
    with open(os.path.join(ROOT, "core", "policy", "mode-matrix.json")) as f:
        targets = {t["id"]: t for t in json.load(f)["targets"]}
    for p in PROFILES.values():
        assert levels.algorithms(p["security_level"]) == {"signature": p["targets"]["signature"],
                                                          "kem": p["targets"]["key_establishment"]}
    for name in PROFILES[CNSA2]["allowed"]:
        if name.startswith("SLH"):  # category 5, and never presented as a CNSA 2.0 algorithm (ADR 0001 D2)
            assert name.split("-")[3].startswith("256") and not targets.get(name, {"cnsa2": False})["cnsa2"]
        else:
            assert targets[name]["cnsa2"] is True


# ---------------------------------------------------------------- parameter-set detection
@pytest.mark.parametrize("line,want", [
    ("from pqcrypto.sign import ml_dsa_65", ["ML-DSA-65"]),
    ('group = "X25519MLKEM768"', ["ML-KEM-768"]),
    ("dk, err := mlkem.GenerateKey768()", ["ML-KEM-768"]),
    ("k, err := mldsa.GenerateKey(mldsa.MLDSA87())", ["ML-DSA-87"]),
    ("use ml_dsa::{MlDsa65, SigningKey};", ["ML-DSA-65"]),
    ("&ML_DSA_87_SIGNING", ["ML-DSA-87"]),
    ("kyber768.Scheme()", ["Kyber768"]),
    ("from pqcrypto.sign import slh_dsa_sha2_256f", ["SLH-DSA-SHA2-256f"]),
    ("html_kem_7680 = seqml_dsa_65", []),
])
def test_parameter_sets(line, want):
    assert policy_profile.parameter_sets(line) == want


def _pqc_repo(tmp_path):
    (tmp_path / "svc.py").write_text(
        "# ML-DSA-44 in a comment is not a use\nfrom pqcrypto.sign import ml_dsa_65\nfrom pqcrypto.kem import ml_kem_768\n"
        "from pqcrypto.kem import ml_kem_1024\n")
    (tmp_path / "tests").mkdir(); (tmp_path / "tests" / "test_svc.py").write_text("from pqcrypto.sign import ml_dsa_44\n")
    return str(tmp_path)


def test_scan_flags_l3_parameter_sets_only_under_cnsa(tmp_path):
    repo = _pqc_repo(tmp_path)
    assert "policy" not in scan_path(repo)
    pol = scan_path(repo, policy=CNSA2)["policy"]
    assert [(v["algorithm"], v["required"], v["sites"]) for v in pol["violations"]] == [
        ("ML-DSA-65", "ML-DSA-87", ["svc.py:2"]), ("ML-KEM-768", "ML-KEM-1024", ["svc.py:3"])]
    steps = [s for s in plan(scan_path(repo, policy=CNSA2))["steps"] if s.get("policy_violation")]
    assert {s["algorithm"]: s["replacement"] for s in steps} == {"ML-DSA-65": "ML-DSA-87", "ML-KEM-768": "ML-KEM-1024"}


def test_default_scan_and_plan_are_unchanged_by_the_feature():
    inv = scan_path(SAMPLE)
    assert inv == scan_path(SAMPLE, policy=DEFAULT) and "policy" not in inv and "policy_profile" not in plan(inv)
    assert "1024" not in json.dumps([s for s in plan(inv)["steps"] if s["algorithm"] != "DSA/DH"])


def test_cnsa_plan_names_only_category_5_targets():
    pl = plan(scan_path(SAMPLE, policy=CNSA2))
    text = json.dumps(pl["steps"])
    for low in ("ML-KEM-768", "ML-DSA-65", "ML-DSA-44", "SLH-DSA-SHA2-128f"):
        assert low not in text
    assert "SLH-DSA-SHA2-256f (FIPS 205)" in text and "not in NSA's CNSA 2.0 suite" in text


def test_cli_scan_plan_and_usage(tmp_path, capsys, key87):
    out = tmp_path / "out"
    assert cli.main(["scan", _pqc_repo(tmp_path), "--out", str(out), "--policy", "cnsa-2.0"]) == 0
    report = (out / "REPORT.md").read_text()
    assert "NON-COMPLIANT** ML-DSA-65" in report and "NON-COMPLIANT** ML-KEM-768" in report
    b = json.loads((out / "attestation-bundle.json").read_text())
    assert b["policy_profile"] == CNSA2 and "ML-DSA-65" in b["policy_parameters"]["violations"]
    assert cli.main(["plan", SAMPLE, "--policy", "cnsa-2.0", "--out", str(tmp_path / "p.json")]) == 0
    assert json.loads((tmp_path / "p.json").read_text())["policy_profile"] == CNSA2
    for bad in (["scan", SAMPLE, "--policy", "cnsa"], ["plan", SAMPLE, "--policy"], ["plan"], ["plan", "/no/such/dir"]):
        assert cli.main(bad) == 2
    capsys.readouterr()


def test_explicit_level_cannot_contradict_cnsa(tmp_path, capsys):
    for lv in ("L1", "L3"):
        with pytest.raises(ValueError):
            policy_profile.resolve_level(CNSA2, lv)
        assert cli.main(["remediate", SAMPLE, "--out", str(tmp_path), "--policy", CNSA2, "--security-level", lv]) == 2
    assert policy_profile.resolve_level(CNSA2, "L5") == policy_profile.resolve_level(CNSA2) == "L5"
    assert policy_profile.resolve_level(DEFAULT, "L1") == "L1"
    assert "contradicts" in capsys.readouterr().out


# ---------------------------------------------------------------- signed binding
def test_cnsa_bundle_verifies_everywhere(tmp_path, key87):
    b = _signed()
    assert b["verdict"] == "SHIP" and b["policy_profile"] == CNSA2 and b["signature"]["algorithm"].startswith("ML-DSA-87")
    assert verify_bundle(b, [key87])[0] and policy_profile.rejection(b, CNSA2) is None
    code, out = _cli(tmp_path, b, "--trust", key87, "--require-policy", "cnsa-2.0")
    assert code == 0 and '"ml_dsa_87_signature_over_bundle": true' in out, out


def test_default_bundle_records_profile_and_fails_cnsa(tmp_path, aegis_home):
    b = _signed(DEFAULT, policy_profile.record(["ML-DSA-65"], DEFAULT, True))
    assert b["policy_profile"] == DEFAULT and b["verdict"] == "SHIP"
    fp = aegis_home["bundle"]
    assert _cli(tmp_path, b, "--trust", fp)[0] == 0
    assert _cli(tmp_path, b, "--trust", fp, "--require-policy", "nist-default")[0] == 0
    code, out = _cli(tmp_path, b, "--trust", fp, "--require-policy", "cnsa-2.0")
    checks = json.loads(out[:out.rindex("}") + 1])
    assert code == 1 and checks["ml_dsa_65_signature_over_bundle"] is True  # authentic, and still rejected
    assert [checks[k] for k in ("policy_profile", "policy_parameter_sets", "policy_signer_algorithm")] == [False] * 3


def test_ml_dsa_65_output_cannot_ship_under_cnsa(key87):
    b = _signed(params=L3_OUT)
    assert b["verdict"] == "HOLD - policy cnsa-2.0: ML-DSA-65"
    assert _signed(params={"used": [], "violations": [], "hybrid": False})["verdict"].startswith("HOLD - policy")
    assert _signed(params=None)["verdict"].startswith("HOLD - policy")


@pytest.mark.parametrize("edits,failed", [
    # The label says cnsa-2.0 and the signature is valid, but the recorded output is ML-DSA-65.
    ({"policy_parameters": {"used": ["ML-DSA-65"], "violations": [], "hybrid": True}, "verdict": "SHIP"}, "policy_parameter_sets"),
    ({"policy_parameters": {"used": ["ML-DSA-87", "ML-KEM-768"], "violations": [], "hybrid": True}}, "policy_parameter_sets"),
    ({"policy_parameters": {"used": []}}, "policy_parameter_sets"),
    ({"policy_parameters": {"used": "ML-DSA-87"}}, "policy_parameter_sets"),
    ({"policy_parameters": {"used": [["ML-DSA-87"]]}}, "policy_parameter_sets"),
    ({"policy_parameters": None}, "policy_parameter_sets"),
    ({"policy_profile": "nist-default"}, "policy_profile"),
    ({"policy_profile": None}, "policy_profile"),
])
def test_validly_signed_lies_fail_require_policy(tmp_path, key87, edits, failed):
    b = _signed(**edits)
    assert verify_bundle(b, [key87])[0], "the signature itself is valid"
    assert policy_profile.rejection(b, CNSA2)
    code, out = _cli(tmp_path, b, "--trust", key87, "--require-policy", "cnsa-2.0")
    assert code == 1 and f'"{failed}": false' in out, out


def test_cnsa_label_signed_by_ml_dsa_65_fails(tmp_path, aegis_home, key87):
    b = _resign(_signed(), "ML-DSA-65")
    assert "ML-DSA-65" in policy_profile.rejection(b, CNSA2)
    # Claiming ML-DSA-87 in the unsigned algorithm text changes nothing: the pinned key's length decides.
    b["signature"]["algorithm"] = "ML-DSA-87 (FIPS 204)"
    code, out = _cli(tmp_path, b, "--trust", aegis_home["bundle"], "--require-policy", "cnsa-2.0")
    assert code == 1 and '"policy_signer_algorithm": false' in out


def test_editing_the_policy_after_signing_breaks_the_signature(tmp_path, aegis_home):
    b = _signed(DEFAULT, policy_profile.record(["ML-DSA-65"], DEFAULT, True))
    b.update(policy_profile=CNSA2, policy_parameters=L5_OUT)
    code, out = _cli(tmp_path, b, "--trust", aegis_home["bundle"], "--require-policy", "cnsa-2.0")
    assert code == 1 and '"ml_dsa_65_signature_over_bundle": false' in out


def test_policy_definition_level_is_cross_checked(key87):
    v, b = _verifier(), _signed()
    for level, ok in (("L5", True), ("L3", False), (None, False)):
        d = {"security_level": level} if level else {}
        checks = {}
        assert v._policy(b, {"require_policy": CNSA2}, checks, {"policy_definition": d}) is ok
        assert checks["policy_security_level"] is ok


def test_old_bundle_without_the_field_fails_only_when_required(tmp_path):
    from test_verify_examples import EX, FP
    rec = json.loads((EX / "good" / "aegis-run.json").read_text())
    assert "policy_profile" not in rec["bundle"]
    assert _cli(tmp_path, rec, "--trust", FP)[0] == 0
    for p in PROFILES:
        assert _cli(tmp_path, rec, "--trust", FP, "--require-policy", p)[0] == 1
    assert _cli(tmp_path, rec, "--trust", FP, "--require-policy", "cnsa")[0] == 2
    assert _cli(tmp_path, rec, "--trust", FP, "--require-policy")[0] == 2


def test_missing_87_key_holds_with_the_exact_fix(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_HOME", str(tmp_path)); signing.keygen()
    b = _signed()
    assert b["verdict"].startswith("HOLD - bundle unsigned") and "keygen cnsa-2.0" in b["verdict"]
    assert "keygen cnsa-2.0" in signing.signer_ready("ML-DSA-87") and signing.signer_ready() is None


def test_kms_key_must_match_the_policy(key87):
    from aegis.kms_signer import KMSSigner, KMSTransportFake, raw_to_spki, spki_to_raw
    s87 = KMSSigner(key_id="k", transport=KMSTransportFake("ML-DSA-87"))
    b = _signed(); body = {k: v for k, v in b.items() if k != "signature"}
    sig = s87.sign_message(signing_message(body), require="ML-DSA-87")
    assert sig["algorithm"].startswith("ML-DSA-87") and verify_bundle({**body, "signature": sig}, [sig["key_id"]])[0]
    with pytest.raises(ValueError, match="signs with ML-DSA-87"):
        KMSSigner(key_id="k", transport=KMSTransportFake()).sign_message(b"x", require="ML-DSA-87")
    pk = bytes(2592)
    assert spki_to_raw(raw_to_spki(pk)) == pk


def test_dsse_envelope_of_a_cnsa_bundle(key87):
    from aegis import dsse
    env = dsse.envelope({"bundle": _signed()})
    assert dsse.verify(env, [key87])[0]


def test_run_record_policy(key87, aegis_home):
    item = {"id": "wi-1", "verdict": "SHIP", "policy_parameters": L5_OUT}
    rec = runrecord.sign({"kind": "remediation-run", "policy_profile": CNSA2, "items": [item, {"id": "wi-2", "verdict": "HOLD - x"}]})
    assert runrecord.verify(rec, [key87])[0] and runrecord.policy_rejection(rec, CNSA2) is None
    assert runrecord.policy_rejection(rec, DEFAULT)
    bad = runrecord.sign({"kind": "remediation-run", "policy_profile": CNSA2, "items": [{**item, "policy_parameters": L3_OUT}]})
    assert "wi-1" in runrecord.policy_rejection(bad, CNSA2)
    old = runrecord.sign({"kind": "remediation-run", "items": []})
    assert runrecord.verify(old, [aegis_home["bundle"]])[0] and "absent" in runrecord.policy_rejection(old, CNSA2)


def test_remediate_end_to_end_under_cnsa(tmp_path, key87):
    """The real orchestrator (rule-first template, tests, patch-derived mutants) under cnsa-2.0, and the same run's
    record judged by the standalone verifier."""
    from aegis import scope as scopes
    from aegis.inference.adapters import RecordedPort
    from aegis.remediate.orchestrator import Budgets, Orchestrator
    from aegis.sandbox import SandboxRunner
    from test_remediate import FIX, PR_DESC, TOKEN_TESTS, items_for, make_test_proposal
    (w,) = items_for("token")
    script = [make_test_proposal(w.id, levels.render(TOKEN_TESTS, "L5"), path="tests/test_pqc_token.py"), PR_DESC]
    o = Orchestrator(RecordedPort(script), SandboxRunner(backend="none"), Budgets(patch_attempts=1, test_attempts=1),
                     allow_unsandboxed=True, rule_first=True, scope=scopes.load(scopes.QUALIFICATION_SCOPE_V1), policy=CNSA2)
    rec = o.run(os.path.join(FIX, "token", "before"), str(tmp_path / "out"))
    (it,) = rec["items"]
    assert it["verdict"] == "SHIP", it["verdict"]
    assert rec["policy_profile"] == CNSA2 and it["policy_parameters"]["used"] == ["ML-DSA-87"] and it["policy_parameters"]["hybrid"]
    assert runrecord.verify(rec, [key87])[0] and runrecord.policy_rejection(rec, CNSA2) is None
    att = json.loads((tmp_path / "out" / "tree" / ".aegis" / "attestations" / f"{w.id}.json").read_text())
    code, out = _cli(tmp_path, att, "--trust", key87, "--require-policy", "cnsa-2.0")
    assert code == 0 and '"policy_security_level": true' in out, out
