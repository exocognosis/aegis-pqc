"""Stable finding IDs, policy preconditions, pilot scope, and bundle format 1.2 (eligibility)."""
import copy
import dataclasses
import importlib.util
import json
import shutil
from pathlib import Path

import pytest

from aegis import attest
from aegis import scope as scopes
from aegis.findings import finding_id
from aegis.remediate import eligibility as elig
from aegis.remediate import workitems
from aegis.remediate.workitems import plan, policy_sha3
from aegis.scanner import scan_path

ROOT = Path(__file__).parent.parent
FIX = ROOT / "tests" / "fixtures" / "remediation"


def _verifier():
    spec = importlib.util.spec_from_file_location("aegis_verify", ROOT / "tools" / "aegis-verify.py")
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m


def ids(root, rule="ED25519"):
    return {(f["line"], f["symbol"]): f["id"] for f in scan_path(str(root))["findings"] if f["rule"] == rule}


PY_SRC = '''from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


class Signer:
    def __init__(self):
        self.sk = Ed25519PrivateKey.generate()
        self.backup = Ed25519PrivateKey.generate()
        self.backup2 = Ed25519PrivateKey.generate()
'''


# ------------------------------------------------------------ stable finding id

def test_id_survives_line_shifts_and_changes_with_symbol_or_text(tmp_path):
    f = tmp_path / "svc.py"
    f.write_text(PY_SRC)
    before = scan_path(str(tmp_path))["findings"]
    by_line = {x["line"]: x for x in before}
    assert by_line[6]["symbol"] == "Signer.__init__" and by_line[1]["symbol"] == "<module>"
    # identical lines in one symbol get distinct ids (ordinal)
    assert len({x["id"] for x in before}) == len(before) == 4
    # insert unrelated lines above and inside: every id is unchanged
    f.write_text("import os\n\n\n" + PY_SRC.replace("        self.sk", "        x = 1\n        self.sk"))
    assert {x["id"] for x in scan_path(str(tmp_path))["findings"]} == {x["id"] for x in before}
    # rename the enclosing function: the ids of findings inside it change, the import's does not
    f.write_text(PY_SRC.replace("__init__", "setup"))
    after = {x["id"] for x in scan_path(str(tmp_path))["findings"]}
    assert by_line[1]["id"] in after and by_line[6]["id"] not in after
    # edit the matched code: that id changes; a trailing comment does not count as code
    f.write_text(PY_SRC.replace("self.sk = Ed25519PrivateKey.generate()",
                                "self.sk = Ed25519PrivateKey.from_private_bytes(b)"))
    assert by_line[6]["id"] not in {x["id"] for x in scan_path(str(tmp_path))["findings"]}
    f.write_text(PY_SRC.replace("from_private_bytes", "x").replace(
        "self.sk = Ed25519PrivateKey.generate()", "self.sk = Ed25519PrivateKey.generate()   # primary key"))
    assert by_line[6]["id"] in {x["id"] for x in scan_path(str(tmp_path))["findings"]}


def test_id_function_is_the_single_definition():
    a = finding_id("ED25519", "a/b.py", "S.f", "x  =  Ed25519PrivateKey.generate()")
    assert a == finding_id("ED25519", "a\\b.py", "S.f", "x = Ed25519PrivateKey.generate()")
    assert a.startswith("F1-") and len(a) == 35
    assert a != finding_id("ED25519", "a/b.py", "S.g", "x = Ed25519PrivateKey.generate()")
    assert a != finding_id("ED25519", "a/b.py", "S.f", "x = Ed25519PrivateKey.generate()", 1)
    assert a != finding_id("ECDSA", "a/b.py", "S.f", "x = Ed25519PrivateKey.generate()")


def test_every_finding_has_id_and_evidence_and_detection_is_unchanged():
    inv = scan_path(str(ROOT / "examples"))
    assert inv["findings"] and all(f["id"].startswith("F1-") and "evidence" in f and "context_flags" in f
                                   for f in inv["findings"])
    assert len({f["id"] for f in inv["findings"]}) == len(inv["findings"])
    # the AST pass gets ids too
    assert all(f["id"] for f in inv["findings"] if f.get("source") == "ast")


def test_comment_string_and_code_classification(tmp_path):
    (tmp_path / "a.py").write_text('"""Ed25519 signer."""\n# uses Ed25519\nALG = "ed25519"\n'
                                   'from cryptography.hazmat.primitives.asymmetric import ed25519\n')
    fl = {f["line"]: (f["evidence"], f["context_flags"]) for f in scan_path(str(tmp_path))["findings"]}
    assert fl[1][1] == ["comment"] and fl[2][1] == ["comment"]
    assert fl[3][1] == ["string_literal"] and "code" not in fl[3][0]
    assert fl[4] == (["code", "import_resolved", "syntactic_match"], [])


def test_go_symbols_and_comments(tmp_path):
    (tmp_path / "s.go").write_text('package s\n\nimport "crypto/ed25519"\n\n// Ed25519 signer\n'
                                   'func (s *Svc) Sign(m []byte) []byte {\n\treturn ed25519.Sign(s.k, m)\n}\n\n'
                                   'func Other() {\n\t_ = ed25519.PublicKeySize\n}\n')
    fs = {f["line"]: f for f in scan_path(str(tmp_path))["findings"] if f["rule"] == "ED25519"}
    assert fs[3]["context_flags"] == [] and "code" in fs[3]["evidence"]  # a Go import path is a binding
    assert fs[5]["context_flags"] == ["comment"]
    assert fs[7]["symbol"] == "Svc.Sign" and fs[11]["symbol"] == "Other" and "code" in fs[7]["evidence"]


# ------------------------------------------------------------ planning and policy preconditions

def _w(tmp_path, files):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    inv = scan_path(str(tmp_path))
    items, unplanned = plan(inv)
    return inv, items, unplanned


def test_nothing_dropped_silently(tmp_path):
    inv, items, unplanned = _w(tmp_path, {"a.py": PY_SRC + "# Ed25519\nimport hashlib; hashlib.md5(b'')\n",
                                          "tests/test_a.py": "from cryptography.hazmat.primitives.asymmetric "
                                                             "import ed25519\n"})
    planned = {i for w in items for i in w.findings}
    assert planned | {u["id"] for u in unplanned} == {f["id"] for f in inv["findings"]}
    assert not planned & {u["id"] for u in unplanned}
    reasons = {u["reason"].split(":")[0].split(" for rule")[0] for u in unplanned}
    assert {"no remediation policy", "test file", "mention in a comment or docstring, not a usage"} <= reasons


def test_preconditions_pass_on_supported_pattern(tmp_path):
    inv, (w,), _ = _w(tmp_path, {"svc.py": PY_SRC})
    r = elig.check(w, inv, scopes.load())
    assert r["eligible"] and r["preconditions_passed"] and r["in_scope"]
    assert {x["pattern"] for x in r["findings"]} == {"PY-ED25519-001"}
    assert r["policy"]["sha3"] == policy_sha3(w.policy, "Python", "staged")


@pytest.mark.parametrize("src", [
    PY_SRC + "\ndef sign_ed25519(m):\n    return m\n",  # code with no matching pattern
    PY_SRC + '\nKEY_FILE = "ed25519.key"\n',               # string literal (not a wire identifier)
])
def test_companions_ride_with_an_anchor_only_where_scope_allows(tmp_path, src):
    inv, (w,), _ = _w(tmp_path, {"svc.py": src})
    v1 = scopes.load(scopes.PILOT_V1)  # strict: no companions
    r = elig.check(w, inv, v1)
    assert r["preconditions_passed"], r["failures"]
    assert not r["eligible"] and "out of pilot scope" in r["verdict"] and "companion finding" in r["verdict"]
    o = elig.check(w, inv, v1, override=True)  # an override never admits companions
    assert not o["eligible"] and not o["scope_overridden"] and "companion finding" in o["verdict"]
    for sc in (scopes.load(), scopes.load(scopes.QUALIFICATION_SCOPE)):  # pilot v2 (default) and qualification
        assert elig.check(w, inv, sc)["eligible"], sc.id
    q = elig.check(w, inv, scopes.load(scopes.QUALIFICATION_SCOPE))
    roles = {x["role"] for x in q["findings"]}
    assert roles == {"anchor", "companion"}
    assert all(x["pattern"] for x in q["findings"] if x["role"] == "anchor")


def test_item_without_anchor_fails_preconditions(tmp_path):
    inv, (w,), _ = _w(tmp_path, {"svc.py": 'KIND = "ssh-ed25519"\n'})
    for sc in (scopes.load(), scopes.load(scopes.PILOT_V1), scopes.load(scopes.QUALIFICATION_SCOPE)):
        r = elig.check(w, inv, sc, override=True)  # an override never bypasses preconditions
        assert not r["eligible"] and r["verdict"].startswith("HOLD - precondition failed") and "no anchor" in r["verdict"]


def test_scopes_shipped_with_the_engine_load():
    v2_path = scopes.DEFAULT_SCOPE.replace("pilot-v5", "pilot-v2")
    pilot, v1, qual = scopes.load(v2_path), scopes.load(scopes.PILOT_V1), scopes.load(scopes.QUALIFICATION_SCOPE)
    assert (pilot.id, pilot.version) == ("aegis-pilot", "2") and pilot.path == v2_path
    assert (scopes.load().id, scopes.load().version) == ("aegis-pilot", "5")
    assert pilot.companions and qual.companions and not v1.companions
    assert len({pilot.sha3, v1.sha3, qual.sha3}) == 3
    assert "companions" not in v1.document  # absent key: the v1 scope hash predates companions
    # v1 is frozen: a signed bundle under aegis-pilot@1 must keep verifying against this exact hash
    assert v1.sha3 == "95dcc28d82318d1977be1fbcfc56123f94848c8a8b6a759085c73afd3848cf99"
    # v2 = v1 + companions + _vendor/ exclusions (+ wording); same policies, languages, patterns and limits
    for k in ("policies", "eligibility_evidence", "max_files_per_item"):
        assert pilot.document[k] == v1.document[k], k
    assert set(pilot.document["exclude_paths"]) - set(v1.document["exclude_paths"]) == {"_vendor/*", "*/_vendor/*"}
    assert set(v1.document["exclude_paths"]) <= set(pilot.document["exclude_paths"])
    assert pilot.excluded("securesystemslib/_vendor/ed25519/ed25519.py") == "*/_vendor/*"


def test_unsupported_language_is_planned_and_held_out_of_scope(tmp_path):
    inv, (w,), _ = _w(tmp_path, {"s.go": 'package s\n\nimport (\n\ted "crypto/ed25519"\n)\n\n'
                                         'func Sign(k ed25519.PrivateKey, m []byte) []byte {\n'
                                         '\treturn ed25519.Sign(k, m)\n}\n'})
    assert w.language == "Go"
    r = elig.check(w, inv, scopes.load(scopes.PILOT_V4))
    assert r["preconditions_passed"], r["failures"]
    assert not r["eligible"] and "out of pilot scope aegis-pilot@4" in r["verdict"] and "Go not in scope" in r["verdict"]
    assert elig.check(w, inv, scopes.load(scopes.PILOT_V4), override=True)["scope_overridden"]
    v5 = elig.check(w, inv, scopes.load())  # v5 (default) adds Go Ed25519 (GO-ED25519-001)
    assert v5["eligible"] and not v5.get("scope_overridden"), v5["verdict"]


def test_excluded_paths_and_max_files(tmp_path):
    inv, (w,), _ = _w(tmp_path, {"api/generated/k.py": PY_SRC})
    r = elig.check(w, inv, scopes.load())
    assert not r["in_scope"] and "excluded by scope pattern */generated/*" in r["verdict"]
    files = {f"big/m{i}.py": PY_SRC for i in range(9)}
    inv, (w,), _ = _w(tmp_path / "b", files)
    assert "exceeds max_files_per_item 8" in elig.check(w, inv, scopes.load())["verdict"]


# ------------------------------------------------------------ scope file: strict, fail closed, hashed

def test_scope_loader_fails_closed(tmp_path):
    good = json.loads(Path(scopes.DEFAULT_SCOPE).read_text())
    cases = [({**good, "extra": 1}, "scope keys must be"), ({**good, "companions": "yes"}, "companions must be"),
             ({**good, "policies": [{**good["policies"][0], "patterns": ["PY-NOPE"]}]}, "unknown pattern"),
             ({**good, "policies": [{**good["policies"][0], "policy": "NOPE"}]}, "unknown policy"),
             ({**good, "policies": [{**good["policies"][0], "languages": ["Python"], "patterns": ["GO-ED25519-001"]}]},
              "language not in scope"),
             ({**good, "eligibility_evidence": ["vibes"]}, "unknown evidence")]
    for doc, msg in cases:
        p = tmp_path / "s.json"; p.write_text(json.dumps(doc))
        with pytest.raises(scopes.ScopeError, match=msg):
            scopes.load(str(p))
    with pytest.raises(scopes.ScopeError):
        scopes.load(str(tmp_path / "missing.json"))


def test_every_scope_or_policy_change_changes_a_hash(tmp_path, monkeypatch):
    good = json.loads(Path(scopes.DEFAULT_SCOPE).read_text())
    base = scopes.load().sha3
    for k, v in (("max_files_per_item", 9), ("exclude_paths", good["exclude_paths"][1:]), ("summary", "x")):
        p = tmp_path / "s.json"; p.write_text(json.dumps({**good, k: v}))
        assert scopes.load(str(p)).sha3 != base
    pol = workitems.POLICIES[0]
    h = policy_sha3(pol, "Python")
    pat = dataclasses.replace(pol.patterns[0], match=pol.patterns[0].match + "|PyNaCl")
    assert policy_sha3(dataclasses.replace(pol, patterns=(pat,) + pol.patterns[1:]), "Python") != h
    assert policy_sha3(dataclasses.replace(pol, required_evidence=()), "Python") != h
    assert policy_sha3(dataclasses.replace(pol, task=pol.task + "!"), "Python") != h
    ex = dict(pol.examples); ex["Python"] = (ex["Python"][0], ex["Python"][1] + "#")
    assert policy_sha3(dataclasses.replace(pol, examples=ex), "Python") != h
    monkeypatch.setitem(workitems.ALLOWED_DEPS, "Python", ("pqcrypto", "cryptography", "liboqs"))
    assert policy_sha3(pol, "Python") != h
    monkeypatch.undo()
    # the Go example is not part of the Python policy hash
    ex = dict(pol.examples); ex["Go"] = (ex["Go"][0], ex["Go"][1] + "//")
    assert policy_sha3(dataclasses.replace(pol, examples=ex), "Python") == h


def test_pilot_scope_doc_is_generated_from_the_allow_list():
    doc = (ROOT / "docs" / "PILOT-SCOPE.md").read_text()
    assert doc == scopes.render_markdown(), "regenerate: python -m aegis.scope > docs/PILOT-SCOPE.md"
    assert scopes.load().sha3 in doc and "PY-ED25519-001" in doc
    tmpl = (ROOT / "docs" / "PILOT-REPORT-TEMPLATE.md").read_text()
    for section in ("Inventory summary", "Ranked channels", "Pull requests", "Bundles", "Verification results",
                    "Residual risk"):
        assert section in tmpl


# ------------------------------------------------------------ orchestrator: refuse before any model call

def _orch(script, **kw):
    from aegis.inference.adapters import RecordedPort
    from aegis.remediate.orchestrator import Budgets, Orchestrator
    from aegis.sandbox import SandboxRunner
    port = RecordedPort(script)
    return Orchestrator(port, SandboxRunner(backend="none"), Budgets(patch_attempts=kw.pop("attempts", 2),
                                                                     test_attempts=3),
                        allow_unsandboxed=True, **kw), port


def test_ineligible_item_holds_with_zero_model_calls(tmp_path):
    pytest.importorskip("jsonschema")
    repo = tmp_path / "repo"
    shutil.copytree(FIX / "wrapper" / "before", repo)
    (repo / "auth" / "signer.py").write_text((repo / "auth" / "signer.py").read_text()
                                             + '\nKIND = "ssh-ed25519"\n')
    o, port = _orch([])
    rec = o.run(str(repo), str(tmp_path / "out"))
    (it,) = rec["items"]
    assert it["verdict"].startswith("HOLD - precondition failed") and "wire_identifier" in it["verdict"]
    assert port.calls == []
    assert rec["scope"]["sha3"] == scopes.load().sha3 and rec["scope"]["override"] is False
    assert set(rec["finding_ids"]) == set(it["findings"]) | {u["id"] for u in rec["unplanned"]}


def test_out_of_scope_needs_override_and_override_is_logged(tmp_path):
    pytest.importorskip("jsonschema")
    repo = tmp_path / "repo"
    (repo / "generated").mkdir(parents=True)
    (repo / "generated" / "k.py").write_text(PY_SRC)
    o, port = _orch([])
    (it,) = o.run(str(repo), str(tmp_path / "o1"))["items"]
    assert "out of pilot scope" in it["verdict"] and port.calls == []
    with pytest.raises(ValueError):
        _orch([], scope_override="  ")
    o, port = _orch([], scope_override="partner asked to include vendored signer")
    rec = o.run(str(repo), str(tmp_path / "o2"))
    (it,) = rec["items"]
    assert rec["scope"]["override"] and rec["scope"]["override_reason"].startswith("partner asked")
    assert it["eligibility"]["scope_overridden"] and "no existing tests" in it["verdict"]
    assert any("SCOPE OVERRIDE" in t["note"] for t in it["transitions"])


# ------------------------------------------------------------ a patch may not touch out-of-item findings

LEGACY = "from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15\n\nPAD = PKCS1v15()\n"


def test_patch_touching_other_findings_is_rejected(tmp_path, aegis_home):
    pytest.importorskip("jsonschema")
    from test_remediate import WRAPPER_STRONG, make_diff, make_test_proposal, proposal
    base = tmp_path / "base"; good = tmp_path / "good"; bad = tmp_path / "bad"
    shutil.copytree(FIX / "wrapper" / "before", base)
    (base / "auth" / "legacy.py").write_text(LEGACY)
    shutil.copytree(FIX / "wrapper" / "after", good)
    (good / "auth" / "legacy.py").write_text(LEGACY)
    shutil.copytree(good, bad)
    (bad / "auth" / "legacy.py").write_text(LEGACY.replace("PAD = PKCS1v15()", "PAD = None"))
    (w,) = [w for w in plan(scan_path(str(base)))[0] if w.policy.id.startswith("ED25519")]
    assert w.files == ("auth/signer.py",)
    bdiff, btouch = make_diff(str(base), str(bad))
    gdiff, gtouch = make_diff(str(base), str(good))
    o, port = _orch([proposal(w.id, bdiff, btouch, ["pqcrypto"]), proposal(w.id, gdiff, gtouch, ["pqcrypto"]),
                     make_test_proposal(w.id, WRAPPER_STRONG)], attempts=2, rollout="cutover")
    rec = o.run(str(base), str(tmp_path / "out"))
    (it,) = [i for i in rec["items"] if i["id"] == w.id]
    notes = [t["note"] for t in it["transitions"] if t["state"] == "RETRY"]
    assert notes and "out-of-item finding" in notes[0]
    assert it["verdict"] == "SHIP", it["transitions"]
    assert (tmp_path / "out" / "tree" / "auth" / "legacy.py").read_text() == LEGACY


def test_patch_into_scope_excluded_path_is_rejected(tmp_path):
    pytest.importorskip("jsonschema")
    from test_remediate import make_diff, proposal
    base, bad = tmp_path / "base", tmp_path / "bad"
    shutil.copytree(FIX / "token" / "before", base)
    shutil.copytree(FIX / "token" / "after", bad)
    (bad / "generated").mkdir()
    (bad / "generated" / "x.py").write_text("X = 1\n")
    (w,) = plan(scan_path(str(base)))[0]
    assert w.allowed_paths == ("",)  # root-level item: the applier alone would accept any path
    diff, touches = make_diff(str(base), str(bad))
    o, _ = _orch([proposal(w.id, diff, touches, ["pqcrypto"])], attempts=1)
    (it,) = o.run(str(base), str(tmp_path / "out"))["items"]
    assert any("scope-excluded" in t["note"] for t in it["transitions"]) and it["verdict"].startswith("HOLD")
    assert not (tmp_path / "out" / "tree" / "generated").exists()


def test_lost_findings_unit(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "legacy.py").write_text(LEGACY)
    (tmp_path / "a" / "svc.py").write_text(PY_SRC)
    inv = scan_path(str(tmp_path))
    (w,) = [w for w in plan(inv)[0] if w.policy.id.startswith("ED25519")]
    prot = elig.protected_ids(inv, w)
    assert prot and not prot & set(w.findings)
    before = {f["id"]: f for f in inv["findings"]}
    (tmp_path / "a" / "legacy.py").write_text("import os\n\n" + LEGACY)  # line shift only
    assert elig.lost_findings(str(tmp_path), prot, before) == []
    (tmp_path / "a" / "legacy.py").write_text(LEGACY.replace("PAD = PKCS1v15()", "PAD = PKCS1v15(1)"))
    assert [f["rule"] for f in elig.lost_findings(str(tmp_path), prot, before)] == ["RSA_KEYGEN"]


# ------------------------------------------------------------ bundle format 1.2

def _ship(tmp_path, scope=None, override=None):
    from test_remediate import WRAPPER_STRONG, good_script, make_test_proposal
    w, p = good_script("wrapper")
    o, _ = _orch([p, make_test_proposal(w.id, WRAPPER_STRONG)], attempts=4, scope=scope, scope_override=override,
                 rollout="cutover")  # cutover-shaped fixture: staged bundles are covered by Task 10 fixtures
    rec = o.run(str(FIX / "wrapper" / "before"), str(tmp_path / "out"))
    (it,) = rec["items"]
    assert it["verdict"] == "SHIP", it["transitions"]
    path = tmp_path / "out" / "tree" / ".aegis" / "attestations" / f"{w.id}.json"
    return it, json.loads(path.read_text())


def test_run_record_policy_hash_equals_bundle_eligibility_hash(tmp_path, aegis_home):
    """Python item (pinned to cutover: the wrapper fixture is cutover-shaped): the hash of the run record's
    policy_definition, which the verifier recomputes, is the hash the bundle's eligibility signs."""
    import hashlib
    _, record = _ship(tmp_path)
    assert record["policy_definition"]["rollout"] == "cutover"
    assert hashlib.sha3_256(scopes.canonical_json(record["policy_definition"])).hexdigest() == \
        record["bundle"]["eligibility"]["policy"]["sha3"]


def test_staged_python_ship_binds_the_staged_policy_hash(tmp_path, aegis_home):
    """End to end under the default pilot scope (staged): the wrapper fixture's staged reference answers reach SHIP,
    and the 1.3 bundle signs the staged policy definition and a staged rollout record."""
    pytest.importorskip("jsonschema")
    import hashlib

    from _qualify_helpers import reference_script
    (w,) = plan(scan_path(str(FIX / "wrapper" / "before")))[0]
    o, _ = _orch(reference_script("wrapper"), attempts=2)
    (it,) = o.run(str(FIX / "wrapper" / "before"), str(tmp_path / "out"))["items"]
    assert it["verdict"] == "SHIP", it["transitions"]
    record = json.loads((tmp_path / "out" / "tree" / ".aegis" / "attestations" / f"{w.id}.json").read_text())
    b = record["bundle"]
    assert b["bundle_version"] == "1.3" and b["eligibility"]["scope"] == scopes.load().ref()
    staged = policy_sha3(workitems.POLICIES[0], "Python", "staged")
    assert staged != policy_sha3(workitems.POLICIES[0], "Python", "cutover")
    assert b["eligibility"]["policy"]["sha3"] == staged
    assert record["policy_definition"]["rollout"] == "staged"
    assert hashlib.sha3_256(scopes.canonical_json(record["policy_definition"])).hexdigest() == staged
    assert b["rollout"]["strategy"] == "staged" and b["rollout"]["helper"]["file"] == "auth/aegis_pqc_rollout.py"
    ok, checks = _verifier().verify_bundle(record, {aegis_home["bundle"]}, policy={"require_rollout": "staged"})
    assert ok, checks


def test_bundle_12_binds_eligibility_and_verifies(tmp_path, aegis_home):
    pytest.importorskip("jsonschema")
    v = _verifier()
    trust = {aegis_home["bundle"]}
    it, record = _ship(tmp_path)
    b = record["bundle"]
    assert b["bundle_version"] == "1.3"
    el = b["eligibility"]
    assert [x["id"] for x in el["findings"]] == sorted(it["findings"])
    assert el["policy"] == {"id": b["subject"]["policy"], "language": "Python",
                            "sha3": policy_sha3(workitems.POLICIES[0], "Python", "cutover")}
    assert el["scope"] == scopes.load().ref()
    ok, checks = v.verify_bundle(record, trust)
    assert ok, checks
    for k in ("policy_hash_matches", "scope_hash_matches", "eligibility_findings_in_inventory",
              "eligibility_policy_matches_subject", "known_bundle_version"):
        assert checks[k] is True, k
    assert checks["scope_override"] is False

    def tampered(fn):
        r = copy.deepcopy(record); fn(r); return v.verify_bundle(r, trust)

    assert v.verify_bundle(record, trust, require_scope=scopes.load().sha3)[0]
    ok, c = v.verify_bundle(record, trust, require_scope="ab" * 32)
    assert not ok and c["required_scope_matches"] is False
    ok, c = tampered(lambda r: r["policy_definition"]["patterns"][0].update(match=".*"))
    assert not ok and c["policy_hash_matches"] is False
    ok, c = tampered(lambda r: r["scope_document"].update(max_files_per_item=999))
    assert not ok and c["scope_hash_matches"] is False
    ok, c = tampered(lambda r: r["bundle"]["eligibility"]["findings"].append(
        {"id": "F1-" + "0" * 32, "rule": "ED25519", "pattern": "PY-ED25519-001"}))
    assert not ok and c["ml_dsa_65_signature_over_bundle"] is False and c["eligibility_findings_in_inventory"] is False
    ok, c = tampered(lambda r: r["bundle"].update(bundle_version="1.9"))
    assert not ok and c["known_bundle_version"] is False


def test_overridden_scope_is_signed_and_rejected_by_default(tmp_path, aegis_home):
    pytest.importorskip("jsonschema")
    v = _verifier()
    doc = json.loads(Path(scopes.DEFAULT_SCOPE).read_text())
    doc["exclude_paths"] = doc["exclude_paths"] + ["auth/*"]
    p = tmp_path / "narrow.json"; p.write_text(json.dumps(doc))
    narrow = scopes.load(str(p))
    it, record = _ship(tmp_path, scope=narrow, override="partner approved auth/ for week 2")
    sc = record["bundle"]["eligibility"]["scope"]
    assert sc == {"id": "aegis-pilot", "version": "5", "sha3": narrow.sha3, "override": True,
                  "override_reason": "partner approved auth/ for week 2"}
    ok, c = v.verify_bundle(record, {aegis_home["bundle"]})
    assert not ok and c["scope_override"] is True and c["scope_hash_matches"] is True
    assert v.verify_bundle(record, {aegis_home["bundle"]}, allow_scope_override=True)[0]


def test_formats_10_and_11_still_produced_and_verified(aegis_home):
    v = _verifier()
    inv = scan_path(str(FIX / "wrapper" / "before"))
    pl = {"steps": [{"n": 1}]}
    gate = {"passed": True}
    b10 = attest.bundle(inv, pl, gate)
    b11 = attest.bundle(inv, pl, gate, inference=[{"op": "x"}], subject={"policy": "p"})
    assert b10["bundle_version"] == "1.0" and b11["bundle_version"] == "1.1" and "eligibility" not in b11
    assert v.verify_bundle({"bundle": b10, "inventory": inv, "plan": pl}, {aegis_home["bundle"]})[0]
    ok, c = v.verify_bundle({"bundle": b11, "inventory": inv, "plan": pl, "inference": [{"op": "x"}]},
                            {aegis_home["bundle"]})
    assert ok and "scope_override" not in c, c
    ok, c = v.verify_bundle({"bundle": b11, "inventory": inv, "plan": pl, "inference": [{"op": "x"}]},
                            {aegis_home["bundle"]}, require_scope=scopes.load().sha3)
    assert not ok and c["required_scope_matches"] is False


# ------------------------------------------------------------ findings kept out of an item

TWO_PATHS = ("from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n\n\n"
             "def frame_key():\n    return Ed25519PrivateKey.generate()\n\n\n"
             "def relay_key():\n    return Ed25519PrivateKey.generate()\n")


def test_item_sites_lists_suppressed_findings_of_the_items_files(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "svc.py").write_text(TWO_PATHS)
    relay = [f for f in scan_path(str(tmp_path))["findings"] if f.get("symbol") == "relay_key"]
    assert relay
    (tmp_path / ".aegis").mkdir()
    (tmp_path / ".aegis" / "suppressions.json").write_text(json.dumps({"version": 1, "suppressions": [
        {"id": f["id"], "reason": "verified by an external relay", "expires": "2099-01-01", "author": "ops"}
        for f in relay]}))
    inv = scan_path(str(tmp_path))
    (w,) = plan(inv)[0]
    assert not {f["id"] for f in relay} & set(w.findings)
    in_item, kept = elig.item_sites(inv, w)
    assert in_item and all("frame_key" in s or "<module>" in s for s in in_item)
    assert [s for s, _ in kept] == [f"a/svc.py:{f['line']} relay_key ({f['rule']})" for f in relay]
    assert all(r == "suppressed: verified by an external relay" for _, r in kept)
    assert {f["id"] for f in relay} <= elig.protected_ids(inv, w)  # the patch must leave them in place


def test_item_sites_empty_when_nothing_is_kept_out(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "a" / "svc.py").write_text(TWO_PATHS)
    inv = scan_path(str(tmp_path))
    (w,) = plan(inv)[0]
    assert elig.item_sites(inv, w)[1] == ()
