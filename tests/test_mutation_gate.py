"""The template mutation gate (aegis/mutate_run.py): a mutant counts only when a test, run on real mutated source,
fails. Regressions: mutants used to be written to an already truncated file (every mutant was an empty module, so every
kill was an import error), and mutants whose text had drifted from the template were skipped."""
import shutil
import sys

import pytest

from aegis import go_template, hybrid_template, kex_template, levels, mutate_run, rs_template

PYTEST = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "tests/"]
TEMPLATES = ((hybrid_template.HYBRID_SIGNER, mutate_run.MUTANTS), (kex_template.HYBRID_KEX, mutate_run.KEX_MUTANTS),
             (go_template.HYBRID_GO, mutate_run.GO_MUTANTS), (go_template.HYBRID_GO_CIRCL, mutate_run.GO_CIRCL_MUTANTS),
             (go_template.HYBRID_KEX_GO, mutate_run.GO_KEX_MUTANTS), (rs_template.HYBRID_RS, mutate_run.RS_MUTANTS),
             (rs_template.HYBRID_RS_AWSLC, mutate_run.RS_AWSLC_MUTANTS))


def _tree(tmp_path, test):
    (tmp_path / "tests").mkdir()
    (tmp_path / "m.py").write_text("def ok(x):\n    return x == 1\n")
    (tmp_path / "tests" / "test_m.py").write_text(
        "import os, sys\nsys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))\nimport m\n" + test)
    return str(tmp_path)


STRIP = ("strip", "m.py", "return x == 1", "return True")


def test_weak_tests_leave_a_survivor(tmp_path):
    res = mutate_run.run_mutation_gate_cmd(_tree(tmp_path, "def test_a(): assert m.ok(1)\n"), [STRIP], PYTEST)
    assert res["baseline_tests_pass"] and res["mutants"][0]["status"] == "SURVIVED" and not res["passed"]


def test_strong_tests_kill_and_the_tree_is_untouched(tmp_path):
    root = _tree(tmp_path, "def test_a(): assert m.ok(1) and not m.ok(2)\n")
    res = mutate_run.run_mutation_gate_cmd(root, [STRIP], PYTEST)
    assert res["passed"] and "return x == 1" in (tmp_path / "m.py").read_text()


def test_mutant_that_no_longer_applies_fails_the_gate(tmp_path):
    root = _tree(tmp_path, "def test_a(): assert m.ok(1) and not m.ok(2)\n")
    res = mutate_run.run_mutation_gate_cmd(root, [STRIP, ("gone", "m.py", "not in the file", "x")], PYTEST)
    assert [r["status"] for r in res["mutants"]] == ["KILLED", "NOT_APPLICABLE"]
    assert not res["passed"] and res["kill_rate"] == 0.5


@pytest.mark.skipif(not shutil.which("go"), reason="go not installed")
def test_mutant_that_does_not_build_is_not_a_kill(tmp_path):
    (tmp_path / "go.mod").write_text("module m\n\ngo 1.23\n")
    (tmp_path / "m.go").write_text("package m\n\nfunc OK() bool { return true }\n")
    (tmp_path / "m_test.go").write_text("package m\n\nimport \"testing\"\n\nfunc TestOK(t *testing.T) {\n\tif !OK() {\n\t\tt.Fatal()\n\t}\n}\n")
    res = mutate_run.run_mutation_gate_cmd(str(tmp_path), [("bad", "m.go", "return true", "return 7")], ["go", "test", "./..."])
    assert res["mutants"][0]["status"] == "BUILD_FAILED" and not res["passed"]


@pytest.mark.parametrize("level", list(levels.LEVELS))
def test_every_shipped_mutant_applies_at_every_level(level):
    for template, mutants in TEMPLATES:
        src = levels.render(template, level)
        for name, _f, old, new in mutants:
            assert src.count(levels.render(old, level)) == 1 and old != new, name
