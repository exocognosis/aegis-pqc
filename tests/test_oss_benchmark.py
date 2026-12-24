"""tools/oss_benchmark.py: target list, one target end to end on a local repository (no network), committed outputs."""
import collections
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import oss_benchmark as ob  # noqa: E402


def test_targets_are_pinned_and_cover_the_languages():
    ts = ob.load_targets()["targets"]
    assert 25 <= len(ts) <= 50
    langs = collections.Counter(t["language"] for t in ts)
    assert set(langs) == {"Python", "Go", "Rust", "TypeScript"} and min(langs.values()) >= 5


@pytest.mark.parametrize("bad", [{"repo": "a/b", "commit": "main"}, {"repo": "a/b", "commit": "abc1234"},
                                 {"repo": "--upload-pack=x/b", "commit": "0" * 40}, {"repo": "a/b/c", "commit": "0" * 40}])
def test_unpinned_or_odd_targets_are_refused(tmp_path, bad):
    p = tmp_path / "t.json"
    p.write_text(json.dumps({"targets": [bad]}))
    with pytest.raises(ValueError, match="bad target"):
        ob.load_targets(p)


TARGET = {"repo": "example/repo", "language": "Python", "category": "auth", "commit": "0" * 40}


def _fake_fetch(files):
    def fetch(target, dest, timeout):
        for name, text in files.items():
            p = Path(dest, name)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
    return fetch


def test_one_target_is_measured_under_both_policies(monkeypatch):
    rsa = "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(65537, 3072)\n"
    monkeypatch.setattr(ob, "fetch", _fake_fetch({"svc/a.py": rsa, "tests/test_a.py": rsa, "svc/pq.py": 'ALG = "ML-DSA-65"\n'}))
    row, picked = ob.run_target(TARGET, 120)
    assert row["status"] == "ok", row
    nist, cnsa = row["policies"]["nist-default"], row["policies"]["cnsa-2.0"]
    assert nist["ranked"] and nist["findings"] > nist["ranked"]  # the test file is found, not ranked
    assert nist["algorithms"]["ranked"]["RSA"] == nist["ranked"] and sum(nist["algorithms"]["all"].values()) == nist["findings"]
    assert nist["disallowed_parameter_sets"] == {} and cnsa["disallowed_parameter_sets"] == {"ML-DSA-65": 1}
    assert nist["cbom"]["assets"] >= 1
    assert picked and all(p["file"] == "svc/a.py" for p in picked) and len(picked) <= ob.SAMPLE_PER_TARGET


def test_failures_are_recorded_and_rendered(monkeypatch):
    def boom(*a):
        raise RuntimeError("git fetch failed: gone")

    def slow(*a):
        raise subprocess.TimeoutExpired(["git"], 5)
    monkeypatch.setattr(ob, "fetch", boom)
    failed, _ = ob.run_target(TARGET, 5)
    monkeypatch.setattr(ob, "fetch", slow)
    timed, _ = ob.run_target(TARGET, 5)
    assert (failed["status"], timed["status"]) == ("error", "timeout")
    doc = ob.render({"pinned_on": "x", "wall_seconds": 1, "targets": [failed, timed],
                     "environment": {"aegis": "1", "python": "3", "platform": "p", "jobs": 1}}, None)
    assert "0 of 2" in doc and "git fetch failed: gone" in doc and "git exceeded 5 s" in doc


def test_committed_outputs_match_the_target_list_and_each_other():
    want = {t["repo"]: t["commit"] for t in ob.load_targets()["targets"]}
    results, triage = ob._load(ob.RESULTS), ob._load(ob.TRIAGE)
    assert {r["repo"]: r["commit"] for r in results["targets"]} == want
    assert Path(ob.DOC).read_text() == ob.render(results, triage)  # rerun with --render after editing the triage file
    assert {f["label"] for f in triage["findings"]} <= set(triage["labels"]) and {f["repo"] for f in triage["findings"]} <= set(want)


def test_measure_reports_the_files_not_scanned():
    inv = {"findings": [], "files_not_scanned": {"total": 3, "by_extension": {".kt": 3}}}
    assert ob.measure(inv, 1.0)["not_scanned"] == 3


def test_not_scanned_column_and_triage_date_are_rendered(monkeypatch):
    monkeypatch.setattr(ob, "fetch", _fake_fetch({"a.py": "x = 1\n", "A.kt": "", "B.kt": ""}))
    row, _ = ob.run_target(TARGET, 120)
    doc = ob.render({"pinned_on": "x", "wall_seconds": 1, "targets": [row],
                     "environment": {"aegis": "1", "python": "3", "platform": "p", "jobs": 1}}, ob._load(ob.TRIAGE))
    table = doc.split("## Results")[1].split("## Under")[0]
    header, sep, line = [t for t in table.splitlines() if t.startswith("|")][:3]
    assert header.count("|") == sep.count("|") == line.count("|")
    assert dict(zip(header.split("|"), line.split("|")))[" Not scanned "] == " 2 "
    assert ("Labelled on 2026-12-21, before .tsx, .jsx, .mjs, .cjs, .mts, .cts, .cxx and C++ header files (.hpp, .hh, "
            ".hxx) were read") in doc
    assert "source files in languages Aegis does not read, or that it could not open or examine" in doc


def test_triage_sentence_is_tied_to_its_date_and_failed_targets_are_named():
    row = {"repo": "a/b", "status": "error", "error": "boom"}
    doc = ob.render({"pinned_on": "x", "wall_seconds": 1, "targets": [row],
                     "environment": {"aegis": "1", "python": "3", "platform": "p", "jobs": 1}},
                    {**ob._load(ob.TRIAGE), "labelled_on": "2027-01-02"})
    assert "Labelled on 2027-01-02" not in doc and "files were read" not in doc
    assert "Failed targets:" in doc and "Not scanned:" not in doc
