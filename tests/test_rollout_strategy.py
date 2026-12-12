"""Rollout strategy (staged | cutover): scope key, policy hash binding, Orchestrator._strategy, CLI flag."""
import copy
import json
from types import SimpleNamespace

import pytest

from aegis import scope as scopes
from aegis.remediate.orchestrator import Orchestrator
from aegis.remediate.workitems import policy_by_id, policy_definition, policy_sha3

POL = "ED25519 -> HYBRID-ED25519-MLDSA65"


def _doc(**entry_extra):
    doc = copy.deepcopy(scopes.load(scopes.DEFAULT_SCOPE.replace("pilot-v6", "pilot-v2")).document)
    doc["policies"][0].update(entry_extra)
    return doc


def _write(tmp_path, doc):
    p = tmp_path / "s.json"; p.write_text(json.dumps(doc)); return str(p)


def _orch(**kw):
    return Orchestrator(None, SimpleNamespace(backend="none"), **kw)


def _item(language):
    return SimpleNamespace(language=language, policy=policy_by_id(POL))


def test_v5_stays_loadable_and_v3_still_loads_staged():
    sc = scopes.load(scopes.PILOT_V5)
    assert sc.version == "5" and sc.rollout(POL) == "staged"
    assert sc.strategy(POL, "Go") == "cutover" and sc.rollout("X25519 -> HYBRID-X25519-MLKEM768") == "cutover"
    assert sc.strategy(POL, "Go") == "cutover" and sc.rollout("X25519 -> HYBRID-X25519-MLKEM768") == "cutover"
    v3 = scopes.load(scopes.DEFAULT_SCOPE.replace("pilot-v6", "pilot-v3"))
    assert v3.version == "3" and v3.rollout(POL) == "staged"


def test_v2_entry_without_rollout_is_cutover():
    sc = scopes.load(scopes.DEFAULT_SCOPE.replace("pilot-v6", "pilot-v2"))
    assert "rollout" not in sc.entry(POL) and sc.rollout(POL) == "cutover"


def test_bad_rollout_value_rejected(tmp_path):
    with pytest.raises(scopes.ScopeError, match=r"rollout must be one of .*got 'canary'"):
        scopes.load(_write(tmp_path, _doc(rollout="canary")))
    with pytest.raises(scopes.ScopeError):  # other unknown entry keys are still rejected
        scopes.load(_write(tmp_path, _doc(extra=1)))
    assert scopes.load(_write(tmp_path, _doc(rollout="cutover"))).rollout(POL) == "cutover"


def test_policy_definition_hash_differs_by_strategy():
    p = policy_by_id(POL)
    a, b = policy_definition(p, "Python", "staged"), policy_definition(p, "Python", "cutover")
    assert a["rollout"] == "staged" and b["rollout"] == "cutover"
    assert policy_definition(p, "Python") == b
    assert policy_sha3(p, "Python", "staged") != policy_sha3(p, "Python", "cutover")


def test_go_item_is_always_cutover():
    assert _orch(rollout="staged")._strategy(_item("Go")) == "cutover"


def test_python_strategy_override_and_scope():
    assert _orch()._strategy(_item("Python")) == "staged"
    assert _orch(rollout="cutover")._strategy(_item("Python")) == "cutover"
    with pytest.raises(ValueError):
        _orch(rollout="canary")


def test_eligibility_hash_follows_strategy():
    from pathlib import Path

    from aegis.remediate import eligibility as elig
    from aegis.remediate.workitems import plan
    from aegis.scanner import scan_path
    repo = Path(__file__).parent / "fixtures" / "remediation" / "jwt_eddsa"
    inv = scan_path(str(repo))
    w = plan(inv)[0][0]
    py = w.language == "Python"
    sc = scopes.load()
    assert elig.check(w, inv, sc)["policy"]["sha3"] == policy_sha3(w.policy, w.language, "staged" if py else "cutover")
    assert elig.check(w, inv, sc, False, "cutover")["policy"]["sha3"] == policy_sha3(w.policy, w.language, "cutover")


def test_cli_rollout_flag_parses(monkeypatch, tmp_path):
    from aegis import cli
    seen = {}

    class Stop(Exception):
        pass

    def fake(port, sandbox, budgets, **kw):
        seen.update(kw); raise Stop

    monkeypatch.setattr("aegis.remediate.orchestrator.Orchestrator", fake)
    monkeypatch.setattr(cli, "_make_port", lambda a: None)
    with pytest.raises(Stop):
        cli.remediate_cmd([str(tmp_path), "--out", str(tmp_path / "o"), "--rollout", "cutover"])
    assert seen["rollout"] == "cutover"
    with pytest.raises(Stop):
        cli.remediate_cmd([str(tmp_path), "--out", str(tmp_path / "o")])
    assert seen["rollout"] is None


KEX = "X25519 -> HYBRID-X25519-MLKEM768"


def test_scope_strategy_direct():
    """Scope.strategy is the single home of the rule: only the Python Ed25519 signature policy can be staged."""
    pilot, qual = scopes.load(), scopes.load(scopes.QUALIFICATION_SCOPE)
    v2 = scopes.load(scopes.DEFAULT_SCOPE.replace("pilot-v6", "pilot-v2"))
    assert pilot.strategy(POL, "Python") == "staged"                     # from the scope
    assert pilot.strategy(POL, "Python", "cutover") == "cutover"         # override wins
    assert v2.strategy(POL, "Python") == "cutover" and v2.strategy(POL, "Python", "staged") == "staged"
    for lang in ("Go", "Rust"):                                          # other languages: always cutover
        assert pilot.strategy(POL, lang) == "cutover" and pilot.strategy(POL, lang, "staged") == "cutover"
    for override in (None, "staged", "cutover"):                         # key exchange: always cutover
        assert qual.strategy(KEX, "Python", override) == "cutover"
        assert qual.strategy(KEX, "Go", override) == "cutover"


def test_kex_item_is_cutover_even_with_staged_override():
    o = _orch(rollout="staged", scope=scopes.load(scopes.QUALIFICATION_SCOPE))
    assert o._strategy(SimpleNamespace(language="Python", policy=policy_by_id(KEX))) == "cutover"


def test_rollout_key_rejected_on_other_policies(tmp_path):
    doc = copy.deepcopy(scopes.load(scopes.QUALIFICATION_SCOPE).document)
    kex = next(e for e in doc["policies"] if e["policy"] == KEX)
    for value in ("staged", "cutover"):
        kex["rollout"] = value
        with pytest.raises(scopes.ScopeError, match=r"X25519 .*rollout"):
            scopes.load(_write(tmp_path, doc))


RSA = "RSA -> HYBRID-RSA-MLDSA65"
ECDSA = "ECDSA -> HYBRID-ECDSA-MLDSA65"


def test_v6_is_default_with_rsa_ecdsa_staged():
    sc = scopes.load()
    assert sc.version == "6" and scopes.DEFAULT_SCOPE.endswith("pilot-v6.json")
    assert sc.rollout(RSA) == "staged" and sc.rollout(ECDSA) == "staged" and sc.rollout(POL) == "staged"
    assert sc.strategy(RSA, "Python") == "staged" and sc.strategy(RSA, "Python", "cutover") == "cutover"
    assert sc.strategy(POL, "Go") == "cutover" and sc.rollout("X25519 -> HYBRID-X25519-MLKEM768") == "cutover"
    assert sc.strategy(ECDSA, "Python") == "staged" and sc.strategy(RSA, "Go") == "cutover"
    assert scopes.STAGED_POLICY == POL and RSA in scopes.STAGED_POLICIES and len(scopes.STAGED_POLICIES) == 3


def test_v5_hash_frozen():
    assert scopes.load(scopes.PILOT_V5).sha3 == "196b516d8c2414db1437502ec33136cc8252bf7f82d3006aa410b2a76e69678e"


def test_v6_out_of_scope_text():
    d = scopes.load().document
    lines = d["out_of_scope"]
    assert not any(("RSA" in x or "ECDSA" in x) and "inventoried and ranked only" in x for x in lines)
    for needle in ("RSA encryption", "ECDH", "prehashed", "secp256k1"):
        assert any(needle in x for x in lines), needle
    assert any("standard format" in x.lower() or "external_format" in x for x in lines)
    assert any("aegis-pilot@6" in x and "1.3 or later" in x for x in d["verification"])
