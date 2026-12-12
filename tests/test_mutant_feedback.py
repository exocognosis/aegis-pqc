"""Roadmap 1.3: survivors are fed back to the model as the exact diff each mutant made."""
from aegis.remediate.mutants import Mutant
from aegis.remediate.orchestrator import mutant_diffs


def _mut(i, path, src, desc="strip ML-DSA verify"):
    return Mutant(id=f"M{i}", operator="downgrade-strip-ml-dsa-verify", path=path, line=2, source=src,
                  description=desc)


def test_diff_names_mutant_and_shows_change(tmp_path):
    (tmp_path / "pkg").mkdir()
    (tmp_path / "pkg" / "v.py").write_text("def verify(s):\n    return ml_dsa_verify(s) and ed_verify(s)\n")
    m = _mut(1, "pkg/v.py", "def verify(s):\n    return ed_verify(s)\n")
    out = mutant_diffs(str(tmp_path), [m])
    assert "--- mutant M1 ---" in out
    assert "-    return ml_dsa_verify(s) and ed_verify(s)" in out
    assert "+    return ed_verify(s)" in out
    assert "a/pkg/v.py" in out and "omitted" not in out


def test_budget_omits_whole_diffs_not_hunks(tmp_path):
    (tmp_path / "a.py").write_text("x = 1\n" * 50)
    big = [_mut(i, "a.py", "y = 2\n" * 50) for i in range(3)]
    out = mutant_diffs(str(tmp_path), big, budget=200)
    assert "(diff omitted for size: M0, M1, M2)" in out
    assert "--- mutant" not in out


def test_missing_file_is_named_and_no_survivors_is_empty(tmp_path):
    assert mutant_diffs(str(tmp_path), []) == ""
    assert "omitted for size: M9" in mutant_diffs(str(tmp_path), [_mut(9, "gone.py", "z\n")])
