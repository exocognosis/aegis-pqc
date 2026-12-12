"""Roadmap 1.2: environment-mismatch HOLDs map to a buildable sandbox image."""
from aegis import provision
from aegis.holds import explain_hold

PY_HOLD = ("HOLD - dependency manifest not resolvable: the project requires Python >=3.13 and the sandbox has "
           "Python 3.12.8; use a sandbox image whose Python matches")


def _repo(tmp_path, requires):
    (tmp_path / "pyproject.toml").write_text(f'[project]\nname = "x"\nrequires-python = "{requires}"\n')
    return str(tmp_path)


def test_python_mismatch_is_its_own_kind_with_change_action():
    e = explain_hold(PY_HOLD)
    assert e["kind"] == "sandbox" and e["action"] == "change" and "aegis setup" in e["next_step"]
    assert explain_hold("HOLD - dependency resolution failed: boom")["kind"] == "dependencies"


def test_diagnose_python_picks_pinned_base(tmp_path, monkeypatch):
    monkeypatch.delenv("AEGIS_SANDBOX_IMAGE", raising=False)
    d = provision.diagnose(PY_HOLD, _repo(tmp_path, ">=3.13"))
    assert d.provisionable and d.python == "3.13" and d.tag == "aegis-sandbox-python3.13:local"


def test_diagnose_unpinned_python_is_not_built(tmp_path):
    d = provision.diagnose(PY_HOLD, _repo(tmp_path, ">=3.99"))
    assert not d.provisionable and "pinned sandbox bases" in d.reason


def test_diagnose_rust_and_headers_and_unrelated(tmp_path):
    (tmp_path / "Cargo.toml").write_text("[package]\nname='x'\n")
    assert provision.diagnose(PY_HOLD, str(tmp_path)).rust
    h = provision.diagnose("HOLD - dependency resolution failed: x", str(tmp_path),
                           log="src/a.c:1:10: fatal error: ffi.h: No such file or directory")
    assert not h.provisionable and "ffi.h" in h.reason
    assert provision.diagnose("HOLD - mutation gate: 1 surviving", str(tmp_path)) is None


def test_ensure_image_builds_only_when_absent(tmp_path):
    d = provision.diagnose(PY_HOLD, _repo(tmp_path, ">=3.13"))
    built = []
    tag, note = provision.ensure_image(d, build=lambda t, python=None, rust=False: built.append((t, python)) or 0,
                                       present=lambda t: False)
    assert tag == d.tag and built == [(d.tag, "3.13")] and note.startswith("built")
    assert provision.ensure_image(d, build=lambda *a, **k: 1 / 0, present=lambda t: True)[0] == d.tag
    assert provision.ensure_image(d, build=lambda *a, **k: 2, present=lambda t: False) == (None, f"docker build of {d.tag} exited 2")
