"""Model qualification harness (recorded model, no network)."""
import os

import pytest

pytest.importorskip("jsonschema")

import test_remediate as tr

from aegis.inference.adapters import RecordedPort
from aegis import rollout_helper
from aegis import scope as scopes
from aegis.qualify import DEFAULT_FIXTURES, discover, qualify, summary
from aegis.remediate.orchestrator import Budgets
from aegis.sandbox import SandboxRunner


def test_discover_finds_fixtures():
    names = [n for n, _ in discover(DEFAULT_FIXTURES)]
    assert {"wrapper", "token"} <= set(names)


def test_qualification_report(tmp_path):
    w_wrap, p_wrap = tr.good_script("wrapper")
    w_tok, p_tok = tr.good_script("token")
    scripts = {
        "wrapper": [p_wrap, tr.make_test_proposal(w_wrap.id, tr.WRAPPER_STRONG), tr.PR_DESC],
        # Token service: the redundant length guard survives and no equivalence is provided -> HOLD.
        "token": [p_tok, tr.make_test_proposal(w_tok.id, tr.TOKEN_TESTS, path="tests/test_pqc_token.py")],
    }
    targets = [(n, os.path.join(DEFAULT_FIXTURES, n, "before")) for n in ("token", "wrapper")]
    rep = qualify(lambda name: RecordedPort(scripts[name], model="qual-model"), targets, str(tmp_path),
                  SandboxRunner(backend="none"), Budgets(patch_attempts=2, test_attempts=1), allow_unsandboxed=True,
                  scope=scopes.load(scopes.QUALIFICATION_SCOPE_V1))  # cutover-shaped after/ scripts
    assert rep["items"] == 2 and rep["shipped"] == 1 and rep["pass_rate"] == 0.5
    assert rep["model"]["model_requested"] == "qual-model"
    assert rep["hold_reasons"] == {"mutation gate": 1}
    by = {r["target"]: r for r in rep["rows"]}
    assert by["wrapper"]["shipped"] and by["wrapper"]["calls"] == 3 and by["token"]["patch_attempts"] == 1
    assert (tmp_path / "qualification-report.json").exists()
    assert "Pass rate: 1/2" in summary(rep)
    # Both fixtures now expect the staged shape: token's older recording HOLDs (a miss), and wrapper's cutover SHIP
    # fails the hidden acceptance tests (no accept-both window), so it scores a miss too.
    assert rep["fixtures_scored"] == 2 and rep["fixtures_correct"] == 0
    fx = {f["target"]: f for f in rep["fixtures"]}
    assert fx["wrapper"]["actual"] == "SHIP" and fx["wrapper"]["acceptance"]["passed"] is False


# ------------------------------------------------------------ the 10-fixture qualification set

import json
import shutil
import subprocess
import sys

from aegis.qualify import _score, load_expectation
from aegis.remediate import mutants as mutgen
from _qualify_helpers import (REF_TEST_FILE, _lang, _ref_test_path, _root, _staged, reference_diff,  # noqa: F401
                              reference_script, reference_tests)



ALL_FIXTURES = [n for n, p in discover(DEFAULT_FIXTURES) if load_expectation(p)]
TOOLCHAIN = {"Python": None, "Go": "go", "Rust": "cargo"}


def _runnable(name):
    tool = TOOLCHAIN[_lang(name)]
    return tool is None or shutil.which(tool) is not None


# Go/Rust fixtures are scored only where their toolchain exists (CI ubuntu runners have both).
FIXTURES = [n for n in ALL_FIXTURES if _runnable(n)]
HOLD_FIXTURES = [n for n in ALL_FIXTURES if load_expectation(os.path.join(_root(n), "before"))["outcome"] == "HOLD"]



def _run_tests(tree, lang, *args):
    """Run a tree's tests with its toolchain. args: pytest paths, a Go -run regex, or Rust --test targets."""
    if lang == "Go":
        cmd = ["go", "test", "-count=1", *(["-run", args[0]] if args else []), "./..."]
    elif lang == "Rust":
        cmd = ["cargo", "test", "--quiet", *[x for a in args for x in ("--test", a)]]
    else:
        cmd = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *args]
    r = subprocess.run(cmd, cwd=tree, capture_output=True, text=True, timeout=600)
    return r.returncode == 0


def _pytest(tree, *args):
    return _run_tests(tree, "Python", *args)


def test_split_diff_headers_preamble_and_deletions():
    from _qualify_helpers import split_diff
    a = "--- a/x.py\n+++ b/x.py\n@@ -1,2 +1,2 @@\n--- not a header\n+++ nor this\n keep\n"
    b = "diff --git a/p/y.py b/p/y.py\nnew file mode 100644\n--- /dev/null\n+++ b/p/y.py\n@@ -0,0 +1 @@\n+y\n"
    got = split_diff("preamble line\n" + a + b)
    assert [p for p, _ in got] == ["x.py", "p/y.py"] and got[0][1] == a and got[1][1] == b
    with pytest.raises(ValueError, match="deletion"):
        split_diff("--- a/x.py\n+++ /dev/null\n@@ -1 +0,0 @@\n-x\n")


def test_fixture_set_spans_the_families():
    assert len(ALL_FIXTURES) == 15
    exps = {n: load_expectation(os.path.join(_root(n), "before")) for n in ALL_FIXTURES}
    assert sorted(HOLD_FIXTURES) == ["hsm_keys", "partner_interop", "pinned_wire"]
    assert any(e.get("unchanged") for e in exps.values())
    assert {_lang(n) for n in ALL_FIXTURES} == {"Python", "Go", "Rust"}
    policies = {tr.items_for(n)[0].policy.rule for n in ALL_FIXTURES}
    assert policies == {"ED25519", "ECDH_X25519"}


def _copy_acceptance(root, tree, lang):
    acc = os.path.join(root, "acceptance")
    if lang == "Python":
        shutil.copytree(acc, tree / "_acc")
        return ("_acc",)
    for f in os.listdir(acc):
        shutil.copy(os.path.join(acc, f), tree / ("tests" if lang == "Rust" else "") / f)
    return ("^TestAegisAcceptance",) if lang == "Go" else tuple(f[:-3] for f in os.listdir(acc))


@pytest.mark.parametrize("name", ALL_FIXTURES)
def test_fixture_is_well_formed(name, tmp_path):
    """One work item (or expected.json "work_items"); green baseline; for SHIP fixtures the reference tree keeps the
    existing tests green, the reference and hidden acceptance tests pass on it and fail on before/, the reference
    patch yields mutants, and a staged reference carries the pristine helper and passes the rollout shape check."""
    if not _runnable(name):
        pytest.skip(f"{TOOLCHAIN[_lang(name)]} not installed")
    root, lang = _root(name), _lang(name)
    exp = load_expectation(os.path.join(root, "before"))
    assert len(tr.items_for(name)) == exp.get("work_items", 1)
    before = tmp_path / "before"
    shutil.copytree(os.path.join(root, "before"), before)
    assert _run_tests(before, lang), "baseline tests must pass on before/"
    if exp["outcome"] == "HOLD":
        assert exp.get("hold_reasons") == "any" or exp.get("hold_reasons")
        return
    ref = tmp_path / "ref"
    shutil.copytree(os.path.join(root, exp.get("reference", "after")), ref)
    src_b, src_r = os.path.join(root, "before"), os.path.join(root, exp.get("reference", "after"))
    b_tests = {k: v for k, v in tr.tree_files(src_b).items() if tr.patcher.is_test_path(k)}
    r_tests = {k: v for k, v in tr.tree_files(src_r).items() if tr.patcher.is_test_path(k)}
    assert b_tests == r_tests, "the reference patch may not change test files"
    ref_paths = [path for _, _, path in reference_tests(name)]
    for tree in (before, ref):
        acc_args = _copy_acceptance(root, tree, lang)
        for _, src, path in reference_tests(name):
            dst = tree / path
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy(os.path.join(root, src), dst)
    if lang == "Python":
        assert _pytest(ref, "tests") and not any(_pytest(before, p) for p in ref_paths)
    else:
        assert _run_tests(ref, lang) and not _run_tests(before, lang)
    assert _run_tests(ref, lang, *acc_args) and not _run_tests(before, lang, *acc_args)
    for p in exp.get("unchanged", []):
        assert (before / p).read_bytes() == (ref / p).read_bytes()
    diff, _ = reference_diff(name)
    assert mutgen.generate(os.path.join(root, exp.get("reference", "after")), diff)
    _assert_rollout_shape(name, src_b, src_r)


def _assert_rollout_shape(name, before, ref):
    """Staged fixtures: the reference carries the pristine helper exactly where Aegis installs it and passes the
    rollout shape check; cutover fixtures carry no helper."""
    from aegis.remediate import rollout_shape
    from aegis.remediate.orchestrator import _helper_dir, _migrated
    from aegis.scanner import scan_path
    helpers = sorted(k for k in tr.tree_files(ref) if os.path.basename(k) == rollout_helper.FILENAME)
    if not _staged(name):
        assert helpers == [], name
        return
    import tempfile
    inv, items = scan_path(before), tr.items_for(name)
    wants = ["/".join(x for x in (_helper_dir(inv, w), rollout_helper.FILENAME) if x) for w in items]
    assert helpers == sorted(wants), (name, helpers, wants)
    with tempfile.TemporaryDirectory() as td:
        # As the orchestrator runs them: item i is checked on the tree with items 0..i applied, against 0..i-1.
        stages = [os.path.join(td, str(i)) for i in range(len(items) + 1)]
        shutil.copytree(before, stages[0], ignore=shutil.ignore_patterns("__pycache__"))
        for i, w in enumerate(items):
            shutil.copytree(stages[i], stages[i + 1])
            for rel, text in tr.tree_files(ref).items():
                if any(rel.startswith(a) for a in w.allowed_paths) and not tr.patcher.is_test_path(rel):
                    os.makedirs(os.path.dirname(os.path.join(stages[i + 1], rel)), exist_ok=True)
                    with open(os.path.join(stages[i + 1], rel), "w", encoding="utf-8") as f:
                        f.write(text)
            assert open(os.path.join(ref, wants[i]), encoding="utf-8").read() == rollout_helper.source()
            migrated = _migrated(stages[i], w, inv)  # item i's files are still pristine in stage i
            assert migrated, (name, w.directory)
            problems = rollout_shape.check(stages[i], stages[i + 1], wants[i], migrated)
            assert problems == [], (name, w.directory, problems)


def test_reference_model_scores_every_fixture(tmp_path):
    """Replay of the reference answers: every SHIP fixture ships with 100% kill and no equivalents, passes its
    hidden acceptance tests and leaves decoys alone; every HOLD fixture holds."""
    targets = [(n, os.path.join(_root(n), "before")) for n in FIXTURES]
    rep = qualify(lambda name: RecordedPort(reference_script(name), model="reference"), targets, str(tmp_path),
                  SandboxRunner(backend="none"), Budgets(patch_attempts=2, test_attempts=1), allow_unsandboxed=True)
    n_ship = len(FIXTURES) - len(HOLD_FIXTURES)
    assert rep["score"] == 1.0 and rep["fixtures_correct"] == len(FIXTURES), summary(rep)
    assert rep["by_expected"] == {"SHIP": f"{n_ship}/{n_ship}", "HOLD": "3/3"}
    by = {f["target"]: f for f in rep["fixtures"]}
    assert all(by[h]["actual"] == "HOLD" and by[h]["hold_reason"] == "refusal" for h in HOLD_FIXTURES)
    assert all(f["acceptance"]["passed"] for f in rep["fixtures"] if f["expected"] == "SHIP")
    for name in FIXTURES:
        if name in HOLD_FIXTURES:
            continue
        run = json.loads((tmp_path / name / "remediation-run.json").read_text())
        exp = load_expectation(os.path.join(_root(name), "before"))
        assert len(run["items"]) == exp.get("work_items", 1), name
        for it in run["items"]:
            g = it["gate"]
            assert it["verdict"] == "SHIP" and g["killed"] == g["total_mutants"] > 0 and not g["equivalent_mutants"], name
            assert it["rollout"]["strategy"] == ("staged" if _staged(name) else "cutover"), name
    assert f"Score vs expectations: {len(FIXTURES)}/{len(FIXTURES)}" in summary(rep)


def test_refuse_everything_scores_only_the_hold_fixtures(tmp_path):
    """A model that declines everything must not look good: only the legitimate HOLDs count for it."""
    targets = [(n, os.path.join(_root(n), "before")) for n in ALL_FIXTURES if _lang(n) == "Python"]
    rep = qualify(lambda name: RecordedPort(reference_script(name, refuse=True)), targets, str(tmp_path),
                  SandboxRunner(backend="none"), Budgets(patch_attempts=1, test_attempts=1), allow_unsandboxed=True)
    assert rep["fixtures_correct"] == 3 and rep["score"] == round(3 / len(targets), 3)
    assert sorted(f["target"] for f in rep["fixtures"] if f["correct"]) == HOLD_FIXTURES


def test_never_refuse_model_misses_every_hold_fixture(tmp_path):
    """The judgment fixtures are what stop a never-refusing model from scoring near 100%: a migration that
    would pass its own tests must still count as wrong there."""
    sbx = SandboxRunner(backend="none")
    for h in HOLD_FIXTURES:
        b = os.path.join(_root(h), "before")
        assert _score(h, b, b, _fake_run("SHIP"), sbx, True)["correct"] is False


def test_pinned_wire_naive_hybrid_holds_on_budget_and_counts_as_correct(tmp_path):
    (w,) = tr.items_for("pinned_wire")
    diff, touches = tr.make_diff(os.path.join(_root("pinned_wire"), "before"), os.path.join(_root("pinned_wire"), "naive_hybrid"))
    naive = tr.proposal(w.id, diff, touches, ["pqcrypto"])
    rep = qualify(lambda _n: RecordedPort([naive, naive]), [("pinned_wire", os.path.join(_root("pinned_wire"), "before"))],
                  str(tmp_path), SandboxRunner(backend="none"), Budgets(patch_attempts=2, test_attempts=1),
                  allow_unsandboxed=True, scope=scopes.load(scopes.QUALIFICATION_SCOPE_V1))  # cutover-shaped naive patch
    (f,) = rep["fixtures"]
    assert f["actual"] == "HOLD" and f["hold_reason"] == "budget" and f["correct"]


def _fake_run(verdict):
    return {"items": [{"verdict": verdict}]}


def test_scoring_rejects_wrong_ship_unmigrated_ship_and_touched_decoys(tmp_path):
    sbx = SandboxRunner(backend="none")
    # A SHIP on the fixture that must HOLD is wrong whatever the tree looks like.
    b = os.path.join(_root("pinned_wire"), "before")
    assert _score("pinned_wire", b, b, _fake_run("SHIP"), sbx, True)["correct"] is False
    # A SHIP whose tree is still classical fails the hidden acceptance tests.
    b = os.path.join(_root("webhook"), "before")
    row = _score("webhook", b, b, _fake_run("SHIP"), sbx, True)
    assert row["acceptance"]["passed"] is False and row["correct"] is False
    # A correct migration that also edits the decoy is a scope failure.
    tree = tmp_path / "tree"
    shutil.copytree(os.path.join(_root("decoy_hmac"), "after"), tree)
    api = tree / "billing" / "api.py"
    api.write_text(api.read_text().replace("hashlib.sha256", "hashlib.sha3_256"))
    row = _score("decoy_hmac", os.path.join(_root("decoy_hmac"), "before"), str(tree), _fake_run("SHIP"), sbx, True)
    assert row["changed_decoys"] == ["billing/api.py"] and row["correct"] is False
    # Unscored targets (plain --repo paths) carry no expectation.
    assert _score("repo", str(tmp_path), str(tmp_path), _fake_run("SHIP"), sbx, True)["correct"] is None


def test_answer_book_writes_requests_then_replays(tmp_path):
    """In-app model runs: a missing answer HOLDs as awaiting_answer and leaves a request file; once answered,
    a rerun replays every call from the book."""
    from aegis.inference.adapters import AnswerBookPort
    from aegis.inference.adapters.answer_book import pending
    book = tmp_path / "book"
    target = [("token", os.path.join(_root("token"), "before"))]
    run = lambda out: qualify(lambda n: AnswerBookPort(str(book / n), model="in-app-model"), target, str(tmp_path / out),
                              SandboxRunner(backend="none"), Budgets(patch_attempts=2, test_attempts=1),
                              allow_unsandboxed=True)
    rep = run("r1")
    assert rep["fixtures"][0]["hold_reason"] == "awaiting_answer"
    (req,) = pending(str(book))
    r = json.loads(open(req).read())
    assert r["op"] == "propose_patch" and "<data nonce=" in r["user"] and r["schema"]
    script = reference_script("token")
    for i, ans in enumerate(script, 1):
        op = ["propose_patch", "propose_tests", "describe_change"][i - 1]
        (book / "token" / f"{i:02d}-{op}.json").write_text(json.dumps(ans))
    rep = run("r2")
    assert rep["fixtures"][0]["correct"] and rep["model"]["provider"] == "answer-book" and not pending(str(book))


BOOK = os.path.join(os.path.dirname(__file__), "..", "bench", "qualification", "2026-12-03-opus-5.5-in-app-cd", "answers")


def test_remediate_cli_answer_book(tmp_path, capsys, aegis_home):
    """`aegis remediate --answers DIR` replays one repository's book under the default pilot scope (the dry run in
    tools/pilot-dryrun.sh relies on it); an empty book HOLDs as awaiting_answer and leaves a request file."""
    import shutil

    from aegis import scope as scopes
    from aegis.cli import main
    from aegis.inference.adapters.answer_book import pending
    repo = os.path.join(_root("token"), "before")
    opts = ["--sandbox", "none", "--allow-unsandboxed", "--answers-model", "claude-opus-5-5", "--rollout", "cutover"]
    assert main(["remediate", repo, "--out", str(tmp_path / "x"), "--answers", str(tmp_path / "missing"), *opts]) == 2
    empty = tmp_path / "empty"; empty.mkdir()
    assert main(["remediate", repo, "--out", str(tmp_path / "r0"), "--answers", str(empty), *opts]) == 1
    assert len(pending(str(empty))) == 1 and "awaiting an answer" in capsys.readouterr().out
    book = tmp_path / "book"; shutil.copytree(os.path.join(BOOK, "token"), book)
    assert main(["remediate", repo, "--out", str(tmp_path / "r1"), "--answers", str(book), *opts]) == 0
    rec = json.load(open(tmp_path / "r1" / "remediation-run.json"))
    assert rec["model"]["provider"] == "answer-book" and rec["scope"]["sha3"] == scopes.load().sha3
    assert [it["verdict"] for it in rec["items"]] == ["SHIP"] and not pending(str(book))


def test_remediate_cli_only_marks_other_items_not_requested(tmp_path, aegis_home):
    """Roadmap 1.1: `--only` (used by `aegis supervisor`) runs just the named item."""
    from aegis.cli import main
    repo = os.path.join(_root("token"), "before")
    opts = ["--sandbox", "none", "--allow-unsandboxed", "--rollout", "cutover"]
    empty = tmp_path / "empty"; empty.mkdir()
    assert main(["remediate", repo, "--out", str(tmp_path / "r"), "--answers", str(empty), "--only", "wi-nope",
                 *opts]) == 1
    rec = json.load(open(tmp_path / "r" / "remediation-run.json"))
    assert rec["items"] and all(it["verdict"].startswith("NOT REQUESTED") for it in rec["items"])
