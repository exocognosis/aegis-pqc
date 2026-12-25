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


def _repo(tmp_path, requires=None, cargo=False, go=False):
    r = tmp_path / "repo"
    r.mkdir(parents=True)
    if requires:
        (r / "pyproject.toml").write_text(f'[project]\nname = "x"\nrequires-python = "{requires}"\n')
    if go:
        (r / "go.mod").write_text("module x\n\ngo 1.25.0\n")
    if cargo:
        (r / "Cargo.toml").write_text('[package]\nname = "x"\nversion = "0.1.0"\n')
    return str(r)


# ------------------------------------------------------------------ Task 1: per-repository image, Python choice
@pytest.fixture
def present(monkeypatch):
    tags = set()
    monkeypatch.setattr(si, "image_present", lambda tag: tag in tags)
    return tags


def test_image_for_prefers_a_local_build_matching_the_repo(home, tmp_path, present):
    repo = _repo(tmp_path, ">=3.13")
    assert si.image_for(repo) is None  # nothing built: the published default
    present.add("aegis-sandbox-python3.13:local")
    assert si.image_for(repo) == "aegis-sandbox-python3.13:local"


def test_image_for_plain_repo_uses_local_default_build(home, tmp_path, present):
    repo = _repo(tmp_path)
    assert si.image_for(repo) is None
    present.add(si.LOCAL_TAG)
    assert si.image_for(repo) == si.LOCAL_TAG


def test_image_for_two_repos_differ(home, tmp_path, present):
    present.update({si.LOCAL_TAG, "aegis-sandbox-python3.13:local"})
    a = _repo(tmp_path / "a", ">=3.13")
    b = _repo(tmp_path / "b")
    assert (si.image_for(a), si.image_for(b)) == ("aegis-sandbox-python3.13:local", si.LOCAL_TAG)


def test_env_still_wins(home, tmp_path, present, monkeypatch):
    present.add(si.LOCAL_TAG)
    monkeypatch.setenv("AEGIS_SANDBOX_IMAGE", "mirror/img@sha256:abc")
    assert si.image_for(_repo(tmp_path)) is None and si.default_image() == "mirror/img@sha256:abc"


@pytest.mark.parametrize("requires,want", [(None, None), (">=3.10", None), (">=3.13", "3.13")])
def test_python_for(tmp_path, requires, want):
    assert si.python_for(_repo(tmp_path, requires)) == want


def test_python_for_unknown(tmp_path):
    with pytest.raises(ValueError, match="3.13"):
        si.python_for(_repo(tmp_path, ">=3.99"))


# ------------------------------------------------------------------ Task 2: aegis setup
@pytest.fixture
def docker(monkeypatch):
    from aegis import __version__
    seen = {"built": [], "present": {}}

    def build(tag=si.LOCAL_TAG, python=None, rust=False, go=False, toolchain=None, native_libs=False):
        seen["built"].append((tag, python, rust))
        seen.setdefault("go", []).append(go)
        seen["present"][tag] = __version__
        return 0
    monkeypatch.setattr(si, "build", build)
    monkeypatch.setattr(si, "image_present", lambda tag: tag in seen["present"])
    monkeypatch.setattr(si, "image_version", lambda tag: seen["present"].get(tag))
    return seen


def test_setup_creates_key_and_builds(home, docker, tmp_path, capsys):
    repo = _repo(tmp_path, ">=3.13")
    assert cli.main(["setup", repo]) == 0
    out = capsys.readouterr().out
    assert "bundle key (ML-DSA-65) fingerprint:" in out and "created" in out
    assert docker["built"] == [("aegis-sandbox-python3.13:local", "3.13", False)]
    assert not (home / "sandbox.json").exists()  # no global state: the image is chosen per repository at run time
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


def test_setup_cargo_builds_rust_even_with_env_image(home, docker, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("AEGIS_SANDBOX_IMAGE", "mirror/img@sha256:abc")
    assert cli.main(["setup", _repo(tmp_path, cargo=True)]) == 0
    assert docker["built"] == [(si.RUST_LOCAL_TAG, None, True)]
    assert "AEGIS_SANDBOX_IMAGE" in capsys.readouterr().out  # warns that the export overrides the build


def test_setup_go_builds_go_image_even_with_env_image(home, docker, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("AEGIS_SANDBOX_IMAGE", "mirror/img@sha256:abc")
    assert cli.main(["setup", _repo(tmp_path, go=True)]) == 0
    assert docker["built"] == [(si.GO_LOCAL_TAG, None, False)] and docker["go"] == [True]
    assert "AEGIS_SANDBOX_IMAGE" in capsys.readouterr().out


def test_sandbox_build_go_uses_go_tag(home, docker, capsys):
    assert cli.main(["sandbox", "build", "--go"]) == 0
    assert docker["built"] == [(si.GO_LOCAL_TAG, None, False)] and docker["go"] == [True]
    assert cli.main(["sandbox", "build", "--go", "--rust"]) == 2


def test_setup_rebuilds_an_image_from_another_version(home, docker, tmp_path, capsys):
    docker["present"][si.LOCAL_TAG] = "0.0.1"
    assert cli.main(["setup", _repo(tmp_path)]) == 0
    assert docker["built"] == [(si.LOCAL_TAG, None, False)]


def test_setup_unknown_python_exits_2(home, docker, tmp_path, capsys):
    assert cli.main(["setup", _repo(tmp_path, ">=3.99")]) == 2
    assert docker["built"] == [] and "3.13" in capsys.readouterr().out


def test_setup_build_failure_exits_1(home, monkeypatch, tmp_path):
    monkeypatch.setattr(si, "build", lambda **k: 1)
    monkeypatch.setattr(si, "image_present", lambda tag: False)
    monkeypatch.setattr(si, "image_version", lambda tag: None)
    assert cli.main(["setup", _repo(tmp_path)]) == 1


# ------------------------------------------------------------------ Task 3: preflight-first remediate, MCP readiness
from aegis.remediate import orchestrator as orch  # noqa: E402

FIXTOKEN = os.path.join(os.path.dirname(__file__), "fixtures", "remediation", "token", "before")


def _remediate(tmp_path, *extra):
    return cli.main(["remediate", FIXTOKEN, "--out", str(tmp_path / "run"), "--sandbox", "none",
                     "--allow-unsandboxed", "--provider", "anthropic", *extra])


def test_remediate_stops_before_the_model_when_nothing_is_ready(home, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(cli, "_make_port", lambda a: object())  # building a port calls no model

    def no_run(self, repo, out, only=None):
        raise AssertionError("the model run started although no item was READY")
    monkeypatch.setattr(orch.Orchestrator, "run", no_run)
    assert _remediate(tmp_path) == 1  # no signing key in this AEGIS_HOME: every item HOLDs on the signer
    out = capsys.readouterr().out
    assert "signer unavailable" in out and "aegis setup" in out


def test_remediate_runs_only_ready_items(home, tmp_path, monkeypatch):
    from aegis import signing
    signing.keygen()
    seen = {}
    monkeypatch.setattr(cli, "_make_port", lambda a: object())
    monkeypatch.setattr(orch.Orchestrator, "preflight",
                        lambda self, repo, out: {"items": [{"id": "wi-1", "verdict": "READY"},
                                                           {"id": "wi-2", "verdict": "HOLD - out of scope"}],
                                                 "ready": ["wi-1"]})

    def run(self, repo, out, only=None):
        seen["only"] = only
        return {"items": [], "signature": {}}
    monkeypatch.setattr(orch.Orchestrator, "run", run)
    _remediate(tmp_path)
    assert seen["only"] == {"wi-1"}


def test_answers_replay_skips_preflight(home, tmp_path, monkeypatch):
    def boom(self, repo, out):
        raise AssertionError("preflight ran for an answer-book replay")
    monkeypatch.setattr(orch.Orchestrator, "preflight", boom)
    monkeypatch.setattr(orch.Orchestrator, "run", lambda self, repo, out, only=None: {"items": [], "signature": {}})
    (tmp_path / "answers").mkdir()
    _remediate(tmp_path, "--answers", str(tmp_path / "answers"))


def test_mcp_readiness_line(home, tmp_path, present):
    from aegis import mcp_server, signing
    line = mcp_server.readiness_line()
    assert "aegis setup" in line and si.default_image() in line
    fp = signing.keygen()
    assert fp in mcp_server.readiness_line()
    assert si.RUST_LOCAL_TAG in mcp_server.readiness_line(workspace=_repo(tmp_path, cargo=True))


def test_mcp_runner_picks_the_image_per_repository(home, tmp_path, present):
    from aegis.mcp_server import AegisTools
    present.add("aegis-sandbox-python3.13:local")
    repo = _repo(tmp_path, ">=3.13")
    t = AegisTools(str(tmp_path), sandbox="none", allow_unsandboxed=True)
    assert t._runner(repo).image == "aegis-sandbox-python3.13:local"
