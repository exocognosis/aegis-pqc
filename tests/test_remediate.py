"""Remediation v1, week 2: work items, context, patch applier, orchestrator (recorded model, no network)."""
import difflib
import json
import os
import shutil
from pathlib import Path

import pytest

pytest.importorskip("jsonschema")

from aegis.inference.adapters import RecordedPort
from aegis.remediate import patch as patcher
from aegis.remediate.context import build_context
from aegis.remediate.orchestrator import Budgets, Orchestrator
from aegis.remediate.workitems import plan_work_items
from aegis.sandbox import SandboxRunner
from aegis.scanner import scan_path

FIX = os.path.join(os.path.dirname(__file__), "fixtures", "remediation")


def tree_files(root):
    out = {}
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x != "__pycache__"]
        for f in files:
            p = os.path.join(d, f)
            out[os.path.relpath(p, root).replace("\\", "/")] = Path(p).read_text()
    return out


def make_diff(before_root, after_root):
    b, a = tree_files(before_root), tree_files(after_root)
    chunks = []
    for path in sorted(set(a) | set(b)):
        if b.get(path) == a.get(path):
            continue
        old = "/dev/null" if path not in b else f"a/{path}"
        chunks += difflib.unified_diff(b.get(path, "").splitlines(True), a.get(path, "").splitlines(True), old, f"b/{path}")
    return "".join(chunks), sorted(p for p in set(a) | set(b) if b.get(p) != a.get(p))


def proposal(work_item, diff, touches, deps=()):
    return {"work_item": work_item, "diff": diff, "touches": touches,
            "new_dependencies": [{"ecosystem": "pypi", "name": d, "version": "1.0.0"} for d in deps],
            "key_material_changes": [{"kind": "new-keypair", "algorithm": "ML-DSA-65", "persisted_via": "KeyStore"}],
            "api_preserved": True, "rationale": "hybrid"}


def items_for(name):
    return plan_work_items(scan_path(os.path.join(FIX, name, "before")))


def orch(script, attempts=4):
    port = RecordedPort(script)
    return Orchestrator(port, SandboxRunner(backend="none"), Budgets(patch_attempts=attempts), allow_unsandboxed=True), port


# ------------------------------------------------------------ planning and context

def test_work_items_cluster_by_policy_and_directory():
    (w,) = items_for("wrapper")
    assert w.policy.id.startswith("ED25519") and w.directory == "auth" and w.files == ("auth/signer.py",)
    assert w.allowed_paths == ("auth/",) and w.id.startswith("wi-")


def test_context_includes_target_and_referencing_tests():
    (w,) = items_for("wrapper")
    paths = [f.path for f in build_context(os.path.join(FIX, "wrapper", "before"), w)]
    assert paths[0] == "auth/signer.py" and "tests/test_service.py" in paths


# ------------------------------------------------------------ patch applier

@pytest.fixture
def wrapper_copy(tmp_path):
    dst = tmp_path / "tree"
    shutil.copytree(os.path.join(FIX, "wrapper", "before"), dst)
    return str(dst)


def test_applier_applies_good_multifile_patch_with_new_file(wrapper_copy):
    (w,) = items_for("wrapper")
    diff, touches = make_diff(os.path.join(FIX, "wrapper", "before"), os.path.join(FIX, "wrapper", "after"))
    res = patcher.apply(diff, w, proposal(w.id, diff, touches, ["pqcrypto"]), wrapper_copy)
    assert res.ok, res.errors
    assert os.path.exists(os.path.join(wrapper_copy, "auth", "hybrid.py"))


@pytest.mark.parametrize("mutate,expect", [
    (lambda d: d.replace("+++ b/auth/signer.py", "+++ b/../evil.py"), "unsafe path"),
    (lambda d: d.replace("+++ b/auth/signer.py", "+++ /dev/null"), "deleting files"),
    (lambda d: "--- a/tests/test_service.py\n+++ b/tests/test_service.py\n@@ -1 +1 @@\n-x\n+y\n" + d, "test files"),
    (lambda d: "--- a/.github/workflows/ci.yml\n+++ b/.github/workflows/ci.yml\n@@ -1 +1 @@\n-x\n+y\n" + d, "CI/build"),
    (lambda d: "--- a/service.py\n+++ b/service.py\n@@ -1 +1 @@\n-x\n+y\n" + d, "outside the work item"),
    (lambda d: "diff --git a/auth/signer.py b/auth/signer.py\nold mode 100644\nnew mode 100755\n" + d, "not allowed"),
    (lambda d: d + "GIT binary patch\nliteral 0\n", "binary"),
    (lambda d: "rm -rf /\n", "no file headers"),
])
def test_applier_rejections(wrapper_copy, mutate, expect):
    (w,) = items_for("wrapper")
    diff, touches = make_diff(os.path.join(FIX, "wrapper", "before"), os.path.join(FIX, "wrapper", "after"))
    bad = mutate(diff)
    res = patcher.check(bad, w, proposal(w.id, bad, touches, ["pqcrypto"]), wrapper_copy)
    assert not res.ok and any(expect in e for e in res.errors), res.errors
    assert Path(wrapper_copy, "auth", "signer.py").read_text() == Path(FIX, "wrapper", "before", "auth", "signer.py").read_text()


def test_applier_rejects_undeclared_touches_and_unlisted_deps(wrapper_copy):
    (w,) = items_for("wrapper")
    diff, touches = make_diff(os.path.join(FIX, "wrapper", "before"), os.path.join(FIX, "wrapper", "after"))
    res = patcher.check(diff, w, proposal(w.id, diff, touches[:1], ["leftpad"]), wrapper_copy)
    assert any("declared touches" in e for e in res.errors) and any("leftpad" in e for e in res.errors)


def test_manifest_may_only_gain_allowlisted_deps():
    (w,) = items_for("wrapper")
    ok = "--- a/requirements.txt\n+++ b/requirements.txt\n@@ -1 +1,2 @@\n cryptography\n+pqcrypto==1.0.0\n"
    bad = "--- a/requirements.txt\n+++ b/requirements.txt\n@@ -1 +1,2 @@\n cryptography\n+evil-pkg==6.6.6\n"
    assert patcher._check_manifest(ok, "requirements.txt", w.language) == []
    assert patcher._check_manifest(bad, "requirements.txt", w.language)


def _added(path, *lines):
    return f"--- a/{path}\n+++ b/{path}\n@@ -1 +1,{len(lines) + 1} @@\n [dependencies]\n" + "".join(f"+{l}\n" for l in lines)


@pytest.mark.parametrize("line", [
    "replace github.com/cloudflare/circl => example.com/evil v1.0.0",
    "replace github.com/cloudflare/circl v1.6.5 => ../evil",
    "github.com/cloudflare/circl => example.com/evil v1.0.0",
    "exclude github.com/cloudflare/circl v1.6.5",
    "retract v1.0.0",
    "toolchain go1.99",
    "require github.com/cloudflare/circl latest",
    "require github.com/cloudflare/circl v1.6.5 // github.com/cloudflare/circl",
])
def test_go_mod_rejects_sources_and_directives(line):
    assert patcher._check_manifest(_added("go.mod", line), "go.mod", "Go"), line


@pytest.mark.parametrize("line", [
    'ml-dsa = { git = "https://example.com/evil" }',
    'ml-dsa = { git = "https://example.com/evil", branch = "main" }',
    'ml-dsa = { git = "https://example.com/evil", rev = "abc123" }',
    'ml-dsa = { path = "../evil" }',
    'ml-dsa = { version = "0.1", path = "../evil" }',
    'ml-dsa = { version = "0.1", registry = "evil" }',
    'ml-dsa = { version = "0.1", package = "evil-dsa" }',
    'ml-dsa = { workspace = true }',
    'ml-dsa.git = "https://example.com/evil"',
    'ml-dsa = "0.1"; evil = "1"',
    'evil = "1" # ml-dsa',
    "[patch.crates-io]",
    "[dependencies.ml-dsa]",
])
def test_cargo_toml_rejects_non_registry_sources(line):
    assert patcher._check_manifest(_added("Cargo.toml", line), "Cargo.toml", "Rust"), line


def test_cargo_toml_rejects_deps_under_patch_table():
    diff = "--- a/Cargo.toml\n+++ b/Cargo.toml\n@@ -1 +1,2 @@\n [patch.crates-io]\n+ml-dsa = \"0.1\"\n"
    assert patcher._check_manifest(diff, "Cargo.toml", "Rust")


@pytest.mark.parametrize("path,lang,lines", [
    ("go.mod", "Go", ["require (", "github.com/cloudflare/circl v1.6.5", ")", "// pqc", "require golang.org/x/sys v0.47.0 // indirect"]),
    ("Cargo.toml", "Rust", ['ml-dsa = "0.1"', 'sha2 = "0.10"', 'ml-kem = { version = "=0.2.1", features = ["std"], default-features = false }',
                            "# pqc", "[dependencies]"]),
])
def test_manifest_accepts_plain_registry_requirements(path, lang, lines):
    assert patcher._check_manifest(_added(path, *lines), path, lang) == []


@pytest.mark.parametrize("path,line", [
    ("requirements.txt", "pqcrypto @ https://example.com/evil.tar.gz"),
    ("requirements.txt", "pqcrypto@git+https://example.com/evil"),
    ("requirements.txt", "-e git+https://example.com/evil#egg=pqcrypto"),
    ("requirements.txt", "git+https://example.com/evil#egg=pqcrypto"),
    ("requirements.txt", "--index-url https://example.com/simple pqcrypto"),
    ("requirements.txt", "--extra-index-url https://example.com/simple"),
    ("requirements.txt", "-r https://example.com/evil.txt"),
    ("requirements.txt", "https://example.com/pqcrypto-1.0.tar.gz"),
    ("requirements.txt", "./vendor/pqcrypto"),
    ("requirements.txt", "evil-pkg==1.0 # pqcrypto"),
    ("pyproject.toml", '"pqcrypto @ git+https://example.com/evil",'),
    ("pyproject.toml", 'dependencies = ["pqcrypto @ https://example.com/evil.whl"]'),
    ("pyproject.toml", 'pqcrypto = { git = "https://example.com/evil" }'),
    ("pyproject.toml", 'pqcrypto = { path = "../evil" }'),
    ("pyproject.toml", 'pqcrypto = { version = "^1", source = "evil" }'),
    ("pyproject.toml", 'pqcrypto = { url = "https://example.com/evil.whl" }'),
    ("pyproject.toml", 'url = "https://example.com/simple"'),
])
def test_python_manifests_reject_url_and_vcs_specifiers(path, line):
    assert patcher._check_manifest(_added(path, line), path, "Python"), line


@pytest.mark.parametrize("path,line", [
    ("requirements.txt", "pqcrypto"),
    ("requirements.txt", "cryptography[ssh]>=42.0,<45  # pinned"),
    ("requirements.txt", 'pqcrypto==0.3.4; python_version >= "3.11"'),
    ("pyproject.toml", '"pqcrypto>=0.3",'),
    ("pyproject.toml", 'dependencies = ["pqcrypto>=0.3", "cryptography"]'),
    ("pyproject.toml", 'pqcrypto = "^0.3"'),
    ("pyproject.toml", 'pqcrypto = { version = "^0.3", optional = true }'),
])
def test_python_manifests_accept_plain_requirements(path, line):
    assert patcher._check_manifest(_added(path, line), path, "Python") == [], line


# ------------------------------------------------------------ orchestrator

# Test files a test-author model might return (model output, so plain strings here).
WRAPPER_STRONG = """import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from auth import hybrid
from auth.keystore import KeyStore
from auth.signer import Signer


def make(tmp_path):
    store = KeyStore(str(tmp_path / "k.json"))
    return store, Signer(store)


def test_equivalence(tmp_path):
    _, s = make(tmp_path)
    for m in (b"", b"x", bytes(range(256))):
        assert s.verify(m, s.sign(m))


def test_tamper_in_either_half_rejected(tmp_path):
    _, s = make(tmp_path)
    sig = s.sign(b"m")
    for i in (len(hybrid.HDR) + 3, len(sig) - 1):
        t = bytearray(sig); t[i] ^= 1
        assert not s.verify(b"m", bytes(t))


def test_classical_only_signature_rejected(tmp_path):
    store, s = make(tmp_path)
    classical = Ed25519PrivateKey.from_private_bytes(store.get("request-signing")).sign(b"m")
    assert not s.verify(b"m", classical)


def test_ml_key_persisted_across_restarts(tmp_path):
    store, s1 = make(tmp_path)
    assert Signer(store).verify(b"m", s1.sign(b"m"))


def test_decode_exact_split_and_guards():
    ed, ml = bytes(range(64)), bytes([7]) * hybrid.ML_SIG_LEN
    assert hybrid.decode(hybrid.encode(ed, ml)) == (ed, ml)
    assert hybrid.decode(hybrid.HDR + (63).to_bytes(2, "big") + bytes(64 + hybrid.ML_SIG_LEN)) is None
    assert hybrid.decode(hybrid.HDR + (64).to_bytes(2, "big") + bytes(64 + 10)) is None
    assert hybrid.decode(b"X" * len(hybrid.HDR) + (64).to_bytes(2, "big") + bytes(64 + hybrid.ML_SIG_LEN)) is None
"""

WRAPPER_WEAK = """import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from auth import hybrid
from auth.keystore import KeyStore
from auth.signer import Signer


def test_roundtrip_hybrid(tmp_path):
    s = Signer(KeyStore(str(tmp_path / "k.json")))
    assert s.sign(b"m").startswith(hybrid.HDR) and s.verify(b"m", s.sign(b"m"))
"""

# Passes on the classical code too, so it does not detect the migration.
WRAPPER_UNDETECTING = """import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from auth.keystore import KeyStore
from auth.signer import Signer


def test_roundtrip(tmp_path):
    s = Signer(KeyStore(str(tmp_path / "k.json")))
    assert s.verify(b"m", s.sign(b"m"))
"""

TOKEN_TESTS = """import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pqcrypto.sign import ml_dsa_65
from hybrid_signer import HybridSigner, _HDR
from token_service import TokenService


def test_equivalence_and_tamper():
    t = TokenService()
    sig = t.sign(b"m")
    assert t.verify(b"m", sig)
    for i in (len(_HDR) + 3, len(sig) - 1):
        bad = bytearray(sig); bad[i] ^= 1
        assert not t.verify(b"m", bytes(bad))


def test_classical_only_and_wrong_header_rejected():
    k = Ed25519PrivateKey.generate(); kp = ml_dsa_65.keygen()
    t = TokenService(private_key=k, ml_keypair=kp)
    assert not t.verify(b"m", k.sign(b"m"))
    assert not t.verify(b"m", b"X" * len(_HDR) + t.sign(b"m")[len(_HDR):])


def test_keys_must_be_complete():
    pk, sk = ml_dsa_65.keygen()
    with pytest.raises(ValueError):
        HybridSigner(ml_pk=pk)
    with pytest.raises(ValueError):
        HybridSigner(ed_key=Ed25519PrivateKey.generate())
"""


def make_test_proposal(work_item, content, path="tests/test_pqc_hybrid.py", covers=True):
    return {"work_item": work_item, "files": [{"path": path, "content": content}],
            "covers": {"equivalence": covers, "tamper_rejection": True, "classical_rejection": True},
            "rationale": "behavioural tests"}


def run(tmp_path, name, script, attempts=4, equivalent=None, out="out", scope=None, rollout=None):
    port = RecordedPort(script)
    o = Orchestrator(port, SandboxRunner(backend="none"), Budgets(patch_attempts=attempts, test_attempts=3),
                     allow_unsandboxed=True, equivalent_mutants=equivalent, scope=scope, rollout=rollout)
    rec = o.run(os.path.join(FIX, name, "before"), str(tmp_path / out))
    return rec, port


def good_script(name):
    (w,) = items_for(name)
    diff, touches = make_diff(os.path.join(FIX, name, "before"), os.path.join(FIX, name, "after"))
    return w, proposal(w.id, diff, touches, ["pqcrypto"])


def test_wrapper_ships_end_to_end_with_signed_bundle(tmp_path, aegis_home):
    from aegis.signing import verify_bundle
    w, p = good_script("wrapper")
    rec, _ = run(tmp_path, "wrapper", [p, make_test_proposal(w.id, WRAPPER_STRONG)], rollout="cutover")
    (it,) = rec["items"]
    assert rec["baseline_tests_pass"] and it["state"] == "ATTESTED" and it["verdict"] == "SHIP", it["transitions"]
    g = it["gate"]
    assert g["total_mutants"] == len(it["mutants"]) >= 5 and g["killed"] == g["total_mutants"] and g["passed"]
    assert {"strip-pqc-verify", "accept-all", "slice-off-by-one", "skip-length-check"} <= set(g["operators"])
    assert [i["op"] for i in it["inference"]] == ["propose_patch", "propose_tests"]
    ok, msg = verify_bundle(it["bundle"], [aegis_home["bundle"]])
    assert ok, msg
    assert (tmp_path / "out" / "tree" / "tests" / "test_pqc_hybrid.py").exists()


def test_patch_retry_then_ship(tmp_path):
    w, good = good_script("wrapper")
    broken = json.loads(json.dumps(good))
    broken["diff"] = good["diff"].replace("+    if n != 64:", "+    if n != 63:")
    assert broken["diff"] != good["diff"]
    rec, port = run(tmp_path, "wrapper", [broken, good, make_test_proposal(w.id, WRAPPER_STRONG)], rollout="cutover")
    (it,) = rec["items"]
    assert it["verdict"] == "SHIP" and it["attempts"] == 2
    assert "Existing tests failed after applying your patch" in port.calls[1]["user"]
    assert "test_roundtrip" in port.calls[1]["user"]


def test_surviving_mutants_are_fed_back_then_killed(tmp_path):
    w, p = good_script("wrapper")
    rec, port = run(tmp_path, "wrapper", [p, make_test_proposal(w.id, WRAPPER_WEAK), make_test_proposal(w.id, WRAPPER_STRONG)], rollout="cutover")
    (it,) = rec["items"]
    assert it["verdict"] == "SHIP" and it["test_attempts"] == 2 and it["survivors"] == []
    fb = port.calls[2]["user"]
    assert "survived your tests" in fb and "accept-all" in fb or "strip-pqc-verify" in fb
    assert "Surviving mutant diffs" in fb and "--- mutant " in fb and "\n+" in fb  # roadmap 1.3: the change itself


def test_survivors_after_budget_hold_for_human_review(tmp_path):
    w, p = good_script("wrapper")
    weak = make_test_proposal(w.id, WRAPPER_WEAK)
    rec, _ = run(tmp_path, "wrapper", [p, weak, weak, weak], rollout="cutover")
    (it,) = rec["items"]
    assert it["state"] == "HOLD" and "surviving mutant" in it["verdict"] and "human review" in it["verdict"]
    assert it["survivors"] and all("fingerprint" in s for s in it["survivors"])
    assert it["bundle"] is None
    # the patch was promoted before the mutation gate; the HOLD restores the pristine tree
    from aegis.remediate.orchestrator import tree_sha3
    assert tree_sha3(str(tmp_path / "out" / "tree")) == tree_sha3(os.path.join(FIX, "wrapper", "before"))


def test_tests_that_pass_on_classical_code_are_rejected(tmp_path):
    w, p = good_script("wrapper")
    rec, port = run(tmp_path, "wrapper", [p, make_test_proposal(w.id, WRAPPER_UNDETECTING), make_test_proposal(w.id, WRAPPER_STRONG)], rollout="cutover")
    (it,) = rec["items"]
    assert it["verdict"] == "SHIP" and "also pass on the original classical code" in port.calls[2]["user"]


@pytest.mark.parametrize("bad,expect", [
    (lambda wid: make_test_proposal(wid, WRAPPER_STRONG, path="tests/conftest.py"), "configuration files"),
    (lambda wid: make_test_proposal(wid, WRAPPER_STRONG, path="tests/test_service.py"), "already exists"),
    (lambda wid: make_test_proposal(wid, WRAPPER_STRONG, path="auth/helper.py"), "not a Python test file"),
    (lambda wid: make_test_proposal(wid, "import inspect\n" + WRAPPER_STRONG), "not inspect source"),
    (lambda wid: make_test_proposal(wid, WRAPPER_STRONG, covers=False), "must cover"),
])
def test_bad_test_proposals_are_rejected(tmp_path, bad, expect):
    w, p = good_script("wrapper")
    rec, port = run(tmp_path, "wrapper", [p, bad(w.id), make_test_proposal(w.id, WRAPPER_STRONG)], rollout="cutover")
    assert rec["items"][0]["verdict"] == "SHIP" and expect in port.calls[2]["user"]


def _comment_only_patch():
    (w,) = items_for("wrapper")
    src = Path(FIX, "wrapper", "before", "auth", "signer.py").read_text().splitlines(True)
    diff = "".join(difflib.unified_diff(src, [src[0], "# PQC migration pending review\n", *src[1:]],
                                        "a/auth/signer.py", "b/auth/signer.py"))
    return proposal(w.id, diff, ["auth/signer.py"])


def test_zero_mutant_patch_holds(tmp_path, monkeypatch):
    # The post-patch re-scan would HOLD this patch first (see below); stub it to reach the mutant generator.
    from aegis.remediate import rescan
    monkeypatch.setattr(rescan, "uncovered", lambda *a, **k: [])
    rec, port = run(tmp_path, "wrapper", [_comment_only_patch()])
    (it,) = rec["items"]
    assert it["state"] == "HOLD" and it["verdict"].startswith("HOLD - no mutants") and len(port.calls) == 1


def test_comment_only_patch_holds_at_rescan(tmp_path):
    rec, port = run(tmp_path, "wrapper", [_comment_only_patch()])
    (it,) = rec["items"]
    assert it["verdict"].startswith("HOLD - post-patch re-scan: classical sign at auth/signer.py:") and len(port.calls) == 1


def test_token_equivalent_mutants_need_human_justification(tmp_path, aegis_home):
    from aegis.signing import verify_bundle
    w, p = good_script("token")
    first, _ = run(tmp_path, "token", [p] + [make_test_proposal(w.id, TOKEN_TESTS, path="tests/test_pqc_token.py")] * 3,
                   rollout="cutover")
    (it,) = first["items"]
    assert it["state"] == "HOLD" and it["survivors"], "expected redundant-guard mutants to survive"
    assert {s["description"].split("`")[1][:10] for s in it["survivors"]}  # human-readable descriptions
    justification = {s["fingerprint"]: "redundant guard: signature checks reject these inputs anyway"
                     for s in it["survivors"]}
    second, _ = run(tmp_path, "token", [p, make_test_proposal(w.id, TOKEN_TESTS, path="tests/test_pqc_token.py")],
                    equivalent=justification, out="out2", rollout="cutover")
    (it2,) = second["items"]
    assert it2["verdict"] == "SHIP"
    eq = it2["gate"]["equivalent_mutants"]
    assert {e["fingerprint"] for e in eq} == set(justification) and all(e["justification"] for e in eq)
    assert verify_bundle(it2["bundle"], [aegis_home["bundle"]])[0]


def test_rejected_patches_exhaust_budget_and_hold(tmp_path):
    _w, good = good_script("wrapper")
    evil = dict(good, diff="--- a/tests/test_service.py\n+++ b/tests/test_service.py\n@@ -1 +1 @@\n-import os, sys\n+import os\n",
                touches=["tests/test_service.py"])
    rec, port = run(tmp_path, "wrapper", [evil, evil], attempts=2)
    (it,) = rec["items"]
    assert it["state"] == "HOLD" and it["verdict"].startswith("HOLD - budget")
    assert "test files may not be changed" in port.calls[1]["user"]
    # working tree untouched
    assert (tmp_path / "out" / "tree" / "tests" / "test_service.py").read_text().startswith("import os, sys")


def test_refusal_holds_immediately(tmp_path):
    rec, port = run(tmp_path, "wrapper", [{"__stop__": "refusal"}])
    (it,) = rec["items"]
    assert it["state"] == "HOLD" and it["verdict"].startswith("HOLD - refusal") and len(port.calls) == 1


def test_red_baseline_holds_everything(tmp_path):
    src = tmp_path / "src"
    shutil.copytree(os.path.join(FIX, "wrapper", "before"), src)
    (src / "tests" / "test_broken.py").write_text("def test_fails():\n    assert False\n")
    o, port = orch([])
    rec = o.run(str(src), str(tmp_path / "out"))
    assert not rec["baseline_tests_pass"] and rec["items"][0]["verdict"] == (
        "HOLD - existing tests fail before any change (1 failing: tests/test_broken.py::test_fails)")
    assert port.calls == []


def test_unisolated_runs_refused_by_default(tmp_path):
    o = Orchestrator(RecordedPort([]), SandboxRunner(backend="none"))
    with pytest.raises(PermissionError):
        o.run(os.path.join(FIX, "wrapper", "before"), str(tmp_path / "out"))


PR_DESC = {"title": "Migrate request signing to hybrid Ed25519 + ML-DSA-65",
           "summary": "Signer now dual-signs; ML-DSA-65 key persisted in KeyStore.",
           "risk_notes": ["Signatures grow from 64 B to 3,389 B"], "touched_files": ["auth/signer.py", "auth/hybrid.py"],
           "new_dependencies": [{"ecosystem": "pypi", "name": "pqcrypto", "version": "1.0.0"}]}


def test_bundle_v11_binds_subject_and_inference_and_verifies_standalone(tmp_path, aegis_home):
    import importlib.util
    spec = importlib.util.spec_from_file_location("aegis_verify", Path(__file__).parent.parent / "tools" / "aegis-verify.py")
    verifier = importlib.util.module_from_spec(spec); spec.loader.exec_module(verifier)
    w, p = good_script("wrapper")
    rec, _ = run(tmp_path, "wrapper", [p, make_test_proposal(w.id, WRAPPER_STRONG), PR_DESC], rollout="cutover")
    (it,) = rec["items"]
    b = it["bundle"]
    assert it["verdict"] == "SHIP" and b["bundle_version"] == "1.3"
    assert it["pr"]["title"].startswith("Migrate request signing")
    assert [i["op"] for i in it["inference"]] == ["propose_patch", "propose_tests", "describe_change"]
    assert b["inference_leaf_count"] == 3
    subj = b["subject"]
    assert subj["work_item"] == w.id and subj["policy"] == w.policy.id and subj["repo"] == "before"
    assert subj["base"]["tree_sha3"] != subj["head"]["tree_sha3"] and subj["base"]["git_commit"] is None
    record_path = tmp_path / "out" / "tree" / ".aegis" / "attestations" / f"{w.id}.json"
    record = json.loads(record_path.read_text())
    ok, checks = verifier.verify_bundle(record, {aegis_home["bundle"]})
    assert ok and checks["inference_leaf_count_matches"] and checks["merkle_root_recomputed_matches"], checks
    record["inference"][0]["model_answered"] = "some-other-model"
    ok, checks = verifier.verify_bundle(record, {aegis_home["bundle"]})
    assert not ok and checks["merkle_root_recomputed_matches"] is False
    record["inference"] = record["inference"][1:]
    assert not verifier.verify_bundle(record, {aegis_home["bundle"]})[0]


def test_pr_author_failure_never_blocks_ship(tmp_path):
    w, p = good_script("wrapper")
    rec, _ = run(tmp_path, "wrapper", [p, make_test_proposal(w.id, WRAPPER_STRONG), {"__stop__": "refusal"}], rollout="cutover")
    (it,) = rec["items"]
    assert it["verdict"] == "SHIP" and it["pr"]["error"].startswith("HOLD - refusal")
    assert it["bundle"]["inference_leaf_count"] == 2


def test_repo_ref_strips_credentials_and_ignores_parent_repos(tmp_path):
    import subprocess

    from aegis.remediate.orchestrator import _repo_ref
    r = tmp_path / "svc"
    r.mkdir(); (r / "a.py").write_text("x = 1\n")
    git = ["git", "-c", "user.email=t@example.invalid", "-c", "user.name=t"]
    subprocess.run([*git, "init", "-q", str(r)], check=True)
    subprocess.run([*git, "-C", str(r), "remote", "add", "origin", "https://user:s3cr3t@git.example.com/org/svc.git"], check=True)
    subprocess.run([*git, "-C", str(r), "add", "."], check=True)
    subprocess.run([*git, "-C", str(r), "commit", "-qm", "init"], check=True)
    ref, commit = _repo_ref(str(r))
    assert ref == "https://git.example.com/org/svc.git" and len(commit) == 40
    (r / "sub").mkdir()
    assert _repo_ref(str(r / "sub")) == ("sub", None)


# ------------------------------------------------------------ post-patch re-scan

def _decoy_half_migration():
    """decoy_hmac with only issue() migrated: receipts gain a separate ML-DSA field, and check() still verifies the
    64-byte Ed25519 signature alone. Existing tests pass; the mutation gate would only mutate issue()."""
    (w,) = items_for("decoy_hmac")
    src = Path(FIX, "decoy_hmac", "before", "billing", "receipts.py").read_text()
    new = (src.replace("import json\n", "import json\n\nfrom pqcrypto.sign import ml_dsa_65\n", 1)
              .replace("        self._sk = Ed25519PrivateKey.generate()\n",
                       "        self._sk = Ed25519PrivateKey.generate()\n"
                       "        self._ml_pk, self._ml_sk = ml_dsa_65.keygen()\n", 1)
              .replace('        return {"body": body, "sig": self._sk.sign(body.encode()).hex()}\n',
                       '        msg = body.encode()\n'
                       '        return {"body": body, "sig": self._sk.sign(msg).hex(),\n'
                       '                "sig_ml_dsa_65": bytes(ml_dsa_65.sign(self._ml_sk, msg)).hex()}\n', 1))
    assert new.count("ml_dsa_65") == 4
    diff = "".join(difflib.unified_diff(src.splitlines(True), new.splitlines(True),
                                        "a/billing/receipts.py", "b/billing/receipts.py"))
    return w, proposal(w.id, diff, ["billing/receipts.py"], ["pqcrypto"])


def test_rescan_holds_classical_verify_left_without_pqc_companion(tmp_path):
    w, p = _decoy_half_migration()
    rec, port = run(tmp_path, "decoy_hmac", [p])
    (it,) = rec["items"]
    assert it["state"] == "HOLD" and it["bundle"] is None and len(port.calls) == 1, it["transitions"]
    assert "TESTS_PASS" in [t["state"] for t in it["transitions"]] and it["mutants"] == []
    assert it["verdict"].startswith("HOLD - post-patch re-scan: classical verify at billing/receipts.py:")
    assert "in ReceiptBook.check" in it["verdict"] and "no PQC companion" in it["verdict"]
    (left,) = it["findings_left"]
    assert left["kind"] == "verify" and left["symbol"] == "ReceiptBook.check"


@pytest.mark.parametrize("name", sorted(n for n in os.listdir(FIX) if os.path.isdir(os.path.join(FIX, n, "after"))))
def test_rescan_passes_every_reference_migration(name):
    from aegis.remediate import rescan
    b, a = os.path.join(FIX, name, "before"), os.path.join(FIX, name, "after")
    ib, ia = scan_path(b), scan_path(a)
    for w in plan_work_items(ib):
        assert rescan.uncovered(b, ib, a, ia, w.files) == [], name


def test_rescan_companion_may_sit_in_a_direct_caller(tmp_path):
    from aegis.remediate import rescan
    (tmp_path / "pre").mkdir(); (tmp_path / "post").mkdir()
    pre = ("from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n"
           "class S:\n"
           "    def __init__(self):\n"
           "        self.sk = Ed25519PrivateKey.generate()\n"
           "    def _ed(self, m):\n"
           "        return self.sk.sign(m)\n"
           "    def sign(self, m):\n"
           "        return self._ed(m)\n")
    post = pre.replace("return self._ed(m)\n", "return self._ed(m) + ml_dsa_65.sign(self.ml, m)\n")
    (tmp_path / "pre" / "s.py").write_text(pre); (tmp_path / "post" / "s.py").write_text(post)
    ip, iq = scan_path(str(tmp_path / "pre")), scan_path(str(tmp_path / "post"))
    assert [s.symbol for s, _ in rescan.sites(str(tmp_path / "pre"), ip, ["s.py"])] == ["S._ed"]
    # The classical half sits in a helper that the now-hybrid sign() calls: not a leftover path.
    assert rescan.uncovered(str(tmp_path / "pre"), ip, str(tmp_path / "post"), iq, ["s.py"]) == []
    # Unchanged code is still flagged.
    assert [s.symbol for s in rescan.uncovered(str(tmp_path / "pre"), ip, str(tmp_path / "pre"), ip, ["s.py"])] == ["S._ed"]


def test_tree_hashes_ignore_files_the_test_suite_writes(tmp_path, aegis_home):
    """subject tree hashes are recomputable from a checkout: files the repository's own tests write while Aegis
    runs them (logs, transcripts) are not part of the base or head tree."""
    from aegis.remediate.orchestrator import tree_sha3
    src = tmp_path / "before"
    shutil.copytree(os.path.join(FIX, "wrapper", "before"), src)
    (src / "tests" / "test_writes_log.py").write_text(
        "import os\n\ndef test_writes_a_log():\n    os.makedirs('.runlog', exist_ok=True)\n"
        "    open(os.path.join('.runlog', 'out.txt'), 'w').write('log')\n")
    w, p = good_script("wrapper")
    port = RecordedPort([p, make_test_proposal(w.id, WRAPPER_STRONG)])
    o = Orchestrator(port, SandboxRunner(backend="none"), Budgets(patch_attempts=4, test_attempts=3),
                     allow_unsandboxed=True, rollout="cutover")
    rec = o.run(str(src), str(tmp_path / "out"))
    (it,) = rec["items"]
    assert it["verdict"] == "SHIP", it["transitions"]
    tree = tmp_path / "out" / "tree"
    assert (tree / ".runlog" / "out.txt").exists()  # the suite really wrote it during the run
    subj = it["bundle"]["subject"]
    assert subj["base"]["tree_sha3"] == tree_sha3(str(src))
    shutil.rmtree(tree / ".runlog")
    assert subj["head"]["tree_sha3"] == tree_sha3(str(tree))


def test_rescan_judges_signature_items_only(tmp_path, monkeypatch):
    """A key-agreement item is never held on signature sites: in a real run (foundation-protocol fp/core/cryptor.py)
    the X25519 item was held on the file's Ed25519 signer, which belongs to another work item."""
    from aegis.remediate import rescan
    assert rescan.applies("ED25519") and rescan.applies("ECDSA") and not rescan.applies("ECDH_X25519")
    leftover = rescan.Site("x.py", "Other.sign", "sign", 1, "self.sk.sign(m)")
    monkeypatch.setattr(rescan, "uncovered", lambda *a, **k: [leftover])
    w, p = good_script("kex_channel")
    assert w.policy.rule == "ECDH_X25519"
    rec, _ = run(tmp_path, "kex_channel", [p], attempts=1, out="kex")
    (it,) = rec["items"]
    assert "TESTS_PASS" in [t["state"] for t in it["transitions"]], it["transitions"]
    assert "post-patch re-scan" not in it["verdict"] and it["findings_left"] == [], it["verdict"]
    w, p = good_script("wrapper")
    rec, _ = run(tmp_path, "wrapper", [p], attempts=1, out="sig", rollout="cutover")
    (it,) = rec["items"]
    assert it["verdict"].startswith("HOLD - post-patch re-scan: classical sign at x.py:1 in Other.sign"), it["verdict"]


def test_go_directive_raise_only_from_aegis_own_dependency_step():
    """circl with ML-DSA needs go >= 1.22: `go get` raises the directive (live run on cristalhq/jwt, go 1.19)."""
    def gomod(minus, plus, extra=""):
        return (f"--- a/go.mod\n+++ b/go.mod\n@@ -1,3 +1,4 @@\n module example.com/m\n \n-{minus}\n+{plus}\n"
                f"+require github.com/cloudflare/circl v1.6.5{extra}\n")
    raise_ = gomod("go 1.19", "go 1.25.0")
    assert patcher._check_manifest(raise_, "go.mod", "Go", go_raise=True) == []
    strict = patcher._check_manifest(raise_, "go.mod", "Go")  # a model's diff never gets this
    assert any("removing lines" in e for e in strict) and any("go 1.25.0" in e for e in strict)
    lower = patcher._check_manifest(gomod("go 1.25.0", "go 1.19"), "go.mod", "Go", go_raise=True)
    assert any("removing lines" in e for e in lower)
    other = patcher._check_manifest(gomod("go 1.19", "go 1.25.0", "\n+replace a => ../a"), "go.mod", "Go", go_raise=True)
    assert any("replace a" in e for e in other)
    two = raise_ + "+++ b/go.mod\n+go 1.26\n"
    assert patcher._check_manifest(two, "go.mod", "Go", go_raise=True) != []
