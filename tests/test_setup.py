"""`aegis setup` and the saved sandbox image (one-command setup design)."""
import json
import os

import pytest

from aegis import cli
from aegis import sandbox_image as si


@pytest.fixture
def home(tmp_path, monkeypatch):
    h = tmp_path / "home"
    h.mkdir()
    monkeypatch.setenv("AEGIS_HOME", str(h))
    monkeypatch.delenv("AEGIS_SANDBOX_IMAGE", raising=False)
    return h


def _repo(tmp_path, requires=None, cargo=False):
    r = tmp_path / "repo"
    r.mkdir()
    if requires:
        (r / "pyproject.toml").write_text(f'[project]\nname = "x"\nrequires-python = "{requires}"\n')
    if cargo:
        (r / "Cargo.toml").write_text('[package]\nname = "x"\nversion = "0.1.0"\n')
    return str(r)


# ------------------------------------------------------------------ Task 1: saved image, Python choice
def test_saved_image_beats_published(home):
    assert si.default_image().startswith(si.REGISTRY_IMAGE)
    si.save_image("aegis-sandbox-python3.13:local")
    assert si.default_image() == "aegis-sandbox-python3.13:local"
    assert json.loads((home / "sandbox.json").read_text())["image"] == "aegis-sandbox-python3.13:local"


def test_env_beats_saved(home, monkeypatch):
    si.save_image("aegis-sandbox-python3.13:local")
    monkeypatch.setenv("AEGIS_SANDBOX_IMAGE", "mirror/img@sha256:abc")
    assert si.default_image() == "mirror/img@sha256:abc"


@pytest.mark.parametrize("requires,want", [(None, None), (">=3.10", None), (">=3.13", "3.13")])
def test_python_for(tmp_path, requires, want):
    assert si.python_for(_repo(tmp_path, requires)) == want


def test_python_for_unknown(tmp_path):
    with pytest.raises(ValueError, match="3.13"):
        si.python_for(_repo(tmp_path, ">=3.99"))


# ------------------------------------------------------------------ Task 2: aegis setup
@pytest.fixture
def docker(monkeypatch):
    seen = {"built": [], "present": set()}

    def build(tag=si.LOCAL_TAG, python=None, rust=False):
        seen["built"].append((tag, python, rust))
        seen["present"].add(tag)
        return 0
    monkeypatch.setattr(si, "build", build)
    monkeypatch.setattr(si, "image_present", lambda tag: tag in seen["present"])
    return seen


def test_setup_creates_key_builds_and_saves(home, docker, tmp_path, capsys):
    repo = _repo(tmp_path, ">=3.13")
    assert cli.main(["setup", repo]) == 0
    out = capsys.readouterr().out
    assert "bundle key (ML-DSA-65) fingerprint:" in out and "created" in out
    assert docker["built"] == [("aegis-sandbox-python3.13:local", "3.13", False)]
    assert si.saved_image() == "aegis-sandbox-python3.13:local"
    assert "aegis remediate" in out and "aegis mcp" in out


def test_setup_twice_keeps_key_and_skips_build(home, docker, tmp_path, capsys):
    repo = _repo(tmp_path, ">=3.13")
    cli.main(["setup", repo])
    key = (home / "aegis.key.json").read_bytes()
    capsys.readouterr()
    assert cli.main(["setup", repo]) == 0
    out = capsys.readouterr().out
    assert (home / "aegis.key.json").read_bytes() == key and "existing" in out
    assert len(docker["built"]) == 1


def test_setup_cargo_builds_rust_and_keeps_saved_python(home, docker, tmp_path):
    si.save_image("aegis-sandbox-python3.13:local")
    assert cli.main(["setup", _repo(tmp_path, cargo=True)]) == 0
    assert docker["built"] == [(si.RUST_LOCAL_TAG, None, True)]
    assert si.saved_image() == "aegis-sandbox-python3.13:local"


def test_setup_unknown_python_exits_2(home, docker, tmp_path, capsys):
    assert cli.main(["setup", _repo(tmp_path, ">=3.99")]) == 2
    assert docker["built"] == [] and "3.13" in capsys.readouterr().out


def test_setup_build_failure_exits_1(home, monkeypatch, tmp_path):
    monkeypatch.setattr(si, "build", lambda **k: 1)
    monkeypatch.setattr(si, "image_present", lambda tag: False)
    assert cli.main(["setup", _repo(tmp_path)]) == 1
    assert si.saved_image() is None
