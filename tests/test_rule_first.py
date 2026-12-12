"""Deterministic-first remediation (aegis/remediate/rule_first.py)."""
import json
import os
import shutil
import subprocess
import sys

from aegis import scope as scopes
from aegis.inference.adapters import RecordedPort
from aegis.remediate import rule_first
from aegis.remediate.orchestrator import Budgets, Orchestrator
from aegis.sandbox import SandboxRunner
from test_remediate import FIX, PR_DESC, TOKEN_TESTS, good_script, items_for, make_test_proposal

ROOT = os.path.join(os.path.dirname(__file__), "..")
QUAL = scopes.QUALIFICATION_SCOPE_V1  # cutover-shaped template runs (token answer book); staged ones below


def _run(tmp_path, name, script, rule_first_on=True, src=None):
    port = RecordedPort(script)
    o = Orchestrator(port, SandboxRunner(backend="none"), Budgets(patch_attempts=4, test_attempts=3),
                     allow_unsandboxed=True, rule_first=rule_first_on, scope=scopes.load(QUAL))
    return o.run(src or os.path.join(FIX, name, "before"), str(tmp_path / "out")), port


def test_template_patch_ships_without_a_model_patch_call(tmp_path, aegis_home):
    (w,) = items_for("token")
    script = [make_test_proposal(w.id, TOKEN_TESTS, path="tests/test_pqc_token.py"), PR_DESC]
    rec, port = _run(tmp_path, "token", script)
    (it,) = rec["items"]
    assert it["verdict"] == "SHIP" and it["patch_source"] == "rule:PY-ED25519-001", it["verdict"]
    assert it["attempts"] == 0                                  # no model patch attempt was spent
    ops = [c["op"] if isinstance(c, dict) else c for c in getattr(port, "calls", [])]
    assert "propose_patch" not in str(ops)
    leaves = [x for x in it["inference"] if x["op"] == "propose_patch"]
    assert leaves == [x for x in leaves if x["provider"] == "rule:PY-ED25519-001" and x["prompt_sha3"] is None]
    # The signed record verifies with the standalone verifier and commits the rule leaf.
    att = tmp_path / "out" / "tree" / ".aegis" / "attestations" / f"{w.id}.json"
    rec_json = json.loads(att.read_text())
    assert any(x.get("provider") == "rule:PY-ED25519-001" for x in rec_json["inference"])
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "aegis-verify.py"), "bundle", str(att),
                        "--trust", aegis_home["bundle"]], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout[-800:]


def test_no_template_for_the_shape_falls_through_unchanged(tmp_path):
    # wrapper is not shaped like the reference token service: the model path runs exactly as before.
    w, p = good_script("wrapper")
    (wi,) = items_for("wrapper")
    assert rule_first.candidate(os.path.join(FIX, "wrapper", "before"), wi,
                                {"findings": [{"pattern": "PY-ED25519-001", "role": "anchor"}]}) is None
    rec, _ = _run(tmp_path, "wrapper", [p])
    (it,) = rec["items"]
    assert it["patch_source"] == "model" and not any(t["state"] == "RULE_PROPOSED" for t in it["transitions"])


def test_rejected_template_falls_back_to_the_model(tmp_path):
    # An existing test pins the classical signature length: the template patch fails it, so Aegis falls back.
    src = tmp_path / "repo"
    shutil.copytree(os.path.join(FIX, "token", "before"), src)
    (src / "tests" / "test_len.py").write_text(
        "import os, sys\nsys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))\n"
        "from token_service import TokenService\n\n"
        "def test_signature_is_64_bytes():\n    assert len(TokenService().sign(b'm')) == 64\n")
    rec, _ = _run(tmp_path, "token", [], src=str(src))
    (it,) = rec["items"]
    states = [t["state"] for t in it["transitions"]]
    assert "RULE_PROPOSED" in states and "RULE_FELL_BACK" in states
    assert it["patch_source"] == "model" and it["attempts"] >= 1  # the model was asked after the fallback


def test_rule_first_is_off_by_default():
    o = Orchestrator(RecordedPort([]), SandboxRunner(backend="none"), allow_unsandboxed=True)
    assert o.rule_first is False


def test_candidate_needs_a_single_known_anchor_pattern():
    (wi,) = items_for("token")
    root = os.path.join(FIX, "token", "before")
    assert rule_first.candidate(root, wi, {"findings": []}) is None
    assert rule_first.candidate(root, wi, {"findings": [{"pattern": "PY-ED25519-001", "role": "anchor"},
                                                        {"pattern": "PY-X25519-001", "role": "anchor"}]}) is None
    c = rule_first.candidate(root, wi, {"findings": [{"pattern": "PY-ED25519-001", "role": "anchor"}]})
    assert c and set(c.files) == {"hybrid_signer.py", "token_service.py"} and c.new_dependencies[0]["name"] == "pqcrypto"
    d = rule_first.unified_diff(root, c.files)
    assert "--- /dev/null\n+++ b/hybrid_signer.py" in d and "--- a/token_service.py" in d


# ---- staged template (PY-ED25519-001), Task 6
import hashlib
import types

from aegis import mutate_run, rollout_helper
from aegis.remediate import mutants as mutgen, rollout_shape

CUTOVER_SHA3 = "b6dc479cfce3c4427f40a1620ae366981ae10f1a5006ec8a37d2ae430883b5cc"  # v2 domain-separated cutover output
ELIG = {"findings": [{"pattern": "PY-ED25519-001", "role": "anchor"}]}
MODE_TESTS = '''import pytest
from token_service import TokenService
MODES = ("classical", "accept-both", "sign-hybrid", "hybrid-only")
PAYLOADS = [b"", b"hello", bytes(range(256))]
def _svc(monkeypatch, mode="accept-both", svc=None):
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", mode)
    return svc or TokenService()
def _classical_sig(svc, p):
    return svc._sk.sign(p)
def _hybrid_sig(monkeypatch, svc, p):
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "sign-hybrid")
    return svc.sign(p)
@pytest.mark.parametrize("mode", MODES)
def test_round_trip_in_each_mode(monkeypatch, mode):
    s = _svc(monkeypatch, mode)
    for p in PAYLOADS:
        assert s.verify(p, s.sign(p)) is True
        assert s.verify(p + b"x", s.sign(p)) is False
def test_signature_kind_per_mode(monkeypatch):
    s = _svc(monkeypatch)
    for mode, hybrid in (("classical", False), ("accept-both", False), ("sign-hybrid", True), ("hybrid-only", True)):
        monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", mode)
        assert s.sign(b"m").startswith(b"AEGIS-HYBRID-2") is hybrid
        assert (len(s.sign(b"m")) == 64) is (not hybrid)
@pytest.mark.parametrize("mode", ("accept-both", "sign-hybrid"))
def test_accepts_both_kinds(monkeypatch, mode):
    s = _svc(monkeypatch)
    c, h = _classical_sig(s, b"m"), _hybrid_sig(monkeypatch, s, b"m")
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", mode)
    assert s.verify(b"m", c) is True and s.verify(b"m", h) is True
def test_hybrid_only_rejects_classical_accepts_hybrid(monkeypatch):
    s = _svc(monkeypatch)
    c, h = _classical_sig(s, b"m"), _hybrid_sig(monkeypatch, s, b"m")
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "hybrid-only")
    assert s.verify(b"m", c) is False and s.verify(b"m", h) is True
def test_classical_mode_rejects_hybrid_accepts_classical(monkeypatch):
    s = _svc(monkeypatch)
    c, h = _classical_sig(s, b"m"), _hybrid_sig(monkeypatch, s, b"m")
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "classical")
    assert s.verify(b"m", h) is False and s.verify(b"m", c) is True
@pytest.mark.parametrize("mode", ("accept-both", "sign-hybrid", "hybrid-only"))
def test_tampered_halves_rejected(monkeypatch, mode):
    s = _svc(monkeypatch)
    h = bytearray(_hybrid_sig(monkeypatch, s, b"m"))
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", mode)
    pqc = bytearray(h); pqc[-1] ^= 1
    ed = bytearray(h); ed[len(b"AEGIS-HYBRID-2") + 2] ^= 1
    assert s.verify(b"m", bytes(pqc)) is False and s.verify(b"m", bytes(ed)) is False
    assert s.verify(b"m", bytes(h)) is True
def test_hybrid_from_another_key_rejected(monkeypatch):
    a, b = _svc(monkeypatch), TokenService()
    a.pqc_public_key_bytes()
    h = _hybrid_sig(monkeypatch, b, b"m")
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "accept-both")
    assert a.verify(b"m", h) is False
def test_lazy_key(monkeypatch):
    s = _svc(monkeypatch, "classical")
    s.sign(b"m"); s.verify(b"m", s.sign(b"m"))
    assert s._ml is None
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "accept-both")
    s.sign(b"m"); s.verify(b"m", b"x" * 64)
    assert s._ml is None
    assert len(s.pqc_public_key_bytes()) > 1000 and s._ml is not None
def test_peer_verifier_with_explicit_key(monkeypatch):
    signer = _svc(monkeypatch, "sign-hybrid")
    h = signer.sign(b"m")
    v = TokenService(private_key=signer._sk, pqc_public_key=signer.pqc_public_key_bytes())
    for mode in ("accept-both", "sign-hybrid", "hybrid-only"):
        monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", mode)
        assert v.verify(b"m", h) is True
    assert v._ml is None
def test_hybrid_only_verifier_without_key_is_loud_and_mints_nothing(monkeypatch):
    from aegis_pqc_rollout import RolloutConfigError
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    for mode in ("sign-hybrid", "hybrid-only"):
        s = _svc(monkeypatch, mode, TokenService(private_key=Ed25519PrivateKey.generate()))
        with pytest.raises(RolloutConfigError): s.verify(b"m", b"x" * 64)
        with pytest.raises(ValueError): s.sign(b"m")
        assert s._ml is None
    f = _svc(monkeypatch, "hybrid-only", TokenService())
    with pytest.raises(RolloutConfigError): f.verify(b"m", b"x" * 64)
    assert f._ml is None
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "accept-both")
    assert f.verify(b"m", b"x" * 64) is False and f._ml is None
def test_existing_key_with_ml_keypair_signs(monkeypatch):
    a = _svc(monkeypatch, "sign-hybrid"); a.sign(b"m")
    b = TokenService(private_key=a._sk, ml_keypair=a.export_ml_keypair())
    assert a.verify(b"m", b.sign(b"m")) is True
def test_peer_file_verifies_peer_hybrid(monkeypatch, tmp_path):
    import json
    from aegis_pqc_rollout import RolloutConfigError
    signer = _svc(monkeypatch, "sign-hybrid")
    h = signer.sign(b"m")
    v = TokenService(private_key=signer._sk)
    f = tmp_path / "peers.json"
    f.write_text(json.dumps({signer.public_key_bytes().hex(): signer.pqc_public_key_bytes().hex()}))
    monkeypatch.setenv("AEGIS_PQC_PEER_KEYS", str(f))
    for mode in ("accept-both", "sign-hybrid", "hybrid-only"):
        monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", mode)
        assert v.verify(b"m", h) is True
    assert v._ml is None
    monkeypatch.delenv("AEGIS_PQC_PEER_KEYS")
    with pytest.raises(RolloutConfigError): v.verify(b"m", h)
def test_invalid_mode_fails_closed(monkeypatch):
    s = _svc(monkeypatch)
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "bogus")
    with pytest.raises(ValueError): s.sign(b"m")
    with pytest.raises(ValueError): s.verify(b"m", b"x")
def test_public_key_bytes_unchanged(monkeypatch):
    s = _svc(monkeypatch)
    assert len(s.public_key_bytes()) == 32
def test_classical_mode_reads_no_pqc_key(monkeypatch):
    import aegis_pqc_rollout
    calls = []
    monkeypatch.setattr(aegis_pqc_rollout, "peer_pqc_key", lambda pk: calls.append(pk))
    s = _svc(monkeypatch)
    h = _hybrid_sig(monkeypatch, TokenService(), b"m")
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "classical")
    assert s.verify(b"m", s.sign(b"m")) is True and s.verify(b"m", h) is False
    assert calls == [] and s._ml is None
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "accept-both")
    assert s.verify(b"m", s.sign(b"m")) is True and len(calls) == 1
'''


def _staged(tmp_path):
    pre = str(tmp_path / "pre")
    tree = str(tmp_path / "tree")
    shutil.copytree(os.path.join(ROOT, "examples", "py-token-service"), pre)
    shutil.copytree(pre, tree)
    item = types.SimpleNamespace(directory="")
    cand = rule_first.candidate(tree, item, ELIG, staged=True)
    diff = rule_first.unified_diff(tree, cand.files)
    for rel, text in cand.files.items():
        with open(os.path.join(tree, rel), "w") as f:
            f.write(text)
    helper_rel = rollout_helper.install(tree, "")
    return pre, tree, cand, diff, helper_rel


def test_cutover_template_unchanged():
    item = types.SimpleNamespace(directory="")
    root = os.path.join(ROOT, "examples", "py-token-service")
    for kw in ({}, {"staged": False}):
        c = rule_first.candidate(root, item, ELIG, **kw)
        assert set(c.files) == {"hybrid_signer.py", "token_service.py"}
        h = hashlib.sha3_256()
        for rel in sorted(c.files):
            h.update(rel.encode() + b"\0" + c.files[rel].encode() + b"\0")
        assert h.hexdigest() == CUTOVER_SHA3 == c.template_sha3


def test_staged_template_shape_and_import_style(tmp_path):
    pre, tree, cand, diff, helper_rel = _staged(tmp_path)
    assert set(cand.files) == {"token_service.py"} and helper_rel == "aegis_pqc_rollout.py"
    assert "import aegis_pqc_rollout as rollout" in cand.files["token_service.py"]
    assert "from . import" not in cand.files["token_service.py"]
    migrated = {"token_service.py": {"TokenService.sign", "TokenService.verify"}}
    assert rollout_shape.check(pre, tree, helper_rel, migrated) == []
    # the template never builds or parses the wire encoding itself
    assert "AEGIS-HYBRID" not in cand.files["token_service.py"] and "struct" not in cand.files["token_service.py"]
    # package-style target dir -> relative import
    pkg = tmp_path / "pkg"
    shutil.copytree(os.path.join(ROOT, "examples", "py-token-service"), pkg)
    (pkg / "__init__.py").write_text("")
    c = rule_first.candidate(str(tmp_path), types.SimpleNamespace(directory="pkg"), ELIG, staged=True)
    assert "from . import aegis_pqc_rollout as rollout" in c.files["pkg/token_service.py"]


def test_staged_template_passes_shape_and_kills_mutants(tmp_path):
    pre, tree, cand, diff, helper_rel = _staged(tmp_path)
    muts = mutgen.generate(tree, diff)
    ops = [m.operator for m in muts]
    assert ops.count("pin-mode") % 4 == 0 and ops.count("pin-mode") >= 8 and "drop-pqc-sign" in ops
    with open(os.path.join(tree, "test_modes.py"), "w") as f:
        f.write(MODE_TESTS)
    cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"]
    gate_in = []
    for m in muts:
        with open(os.path.join(tree, m.path)) as f:
            gate_in.append((m.id, m.path, f.read(), m.source))
    res = mutate_run.run_mutation_gate_cmd(tree, gate_in, cmd, 600)
    survivors = [(r["mutant"], r["status"]) for r in res["mutants"] if r["status"] != "KILLED"]
    assert res["baseline_tests_pass"] and not survivors, survivors
