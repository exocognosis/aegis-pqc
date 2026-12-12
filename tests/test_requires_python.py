"""A project whose requires-python excludes the sandbox interpreter HOLDs with that reason, before pip runs."""
import pytest

from aegis import deps
from aegis.holds import explain_hold
from aegis.remediate.orchestrator import Orchestrator
from aegis.sandbox import SandboxResult


@pytest.mark.parametrize("spec,version,want", [
    (">=3.13", "3.12.7", False), (">=3.13", "3.13.0", True), (">=3.10,<4", "3.12.1", True),
    ("~=3.11", "3.12.0", True), ("~=3.11", "4.0", False), ("==3.12.*", "3.12.9", True),
    ("==3.12.*", "3.13.0", False), ("<3.12", "3.12.0", False), (">3.12", "3.12.5", True),
    ("!=3.12.*", "3.12.1", False), ("<=3.12", "3.12.5", False), ("~=3.11.2", "3.12.0", False),
    (">=3.9; python_version", "3.12", None), (">=3.13.0a1", "3.12", None), (">=3.13", "garbage", None),
])
def test_python_satisfies(spec, version, want):
    assert deps.python_satisfies(spec, version) is want


def test_requires_python_prefers_uv_lock_then_pyproject(tmp_path):
    assert deps.requires_python(str(tmp_path)) is None
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "x"\nrequires-python = ">=3.11"\n')
    assert deps.requires_python(str(tmp_path)) == ">=3.11"
    (tmp_path / "uv.lock").write_text('version = 1\nrequires-python = ">=3.13"\n')
    assert deps.requires_python(str(tmp_path)) == ">=3.13"


class _Probe:
    backend = "docker"

    def __init__(self, out="3.12.7\n", code=0):
        self.out, self.code, self.calls = out, code, 0

    def run(self, tree, cmd, deps=None):
        self.calls += 1
        return SandboxResult(self.code, self.out, "", False, True, "docker")


def _orch(probe):
    o = Orchestrator.__new__(Orchestrator)
    o.sandbox = probe
    return o


def test_mismatch_holds_with_a_precise_change_reason(tmp_path):
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "x"\nrequires-python = ">=3.13"\n')
    with pytest.raises(deps.ManifestError) as e:
        _orch(_Probe())._check_python(str(tmp_path))
    msg = f"HOLD - dependency manifest not resolvable: {e.value}"
    assert "requires Python >=3.13 and the sandbox has Python 3.12.7" in msg
    assert explain_hold(msg)["kind"] == "sandbox" and explain_hold(msg)["action"] == "change"  # roadmap 1.2


def test_match_unknown_or_broken_probe_never_holds(tmp_path):
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "x"\nrequires-python = ">=3.10"\n')
    _orch(_Probe())._check_python(str(tmp_path))                 # inside the range
    _orch(_Probe(code=1))._check_python(str(tmp_path))           # probe failed: pip decides
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "x"\nrequires-python = ">=3.13"\n')
    _orch(_Probe(out=""))._check_python(str(tmp_path))           # no version printed
    _orch(object())._check_python(str(tmp_path))                 # sandbox without run(): advisory only
    p = _Probe()
    (tmp_path / "pyproject.toml").write_text('[project]\nname = "x"\n')
    _orch(p)._check_python(str(tmp_path))
    assert p.calls == 0                                          # nothing declared: no probe at all


def test_sandbox_build_for_another_python_changes_only_the_pinned_base():
    from aegis import sandbox_image as si
    base, alt = si.dockerfile_text(), si.dockerfile_text("3.13")
    diff = [(a, b) for a, b in zip(base.splitlines(), alt.splitlines()) if a != b]
    assert len(base.splitlines()) == len(alt.splitlines()) and len(diff) == 1
    assert diff[0][1] == f"FROM {si.PYTHON_BASES['3.13']}" and "@sha256:" in diff[0][1]
    assert si.local_tag("3.13") == "aegis-sandbox-python3.13:local" and si.local_tag() == si.LOCAL_TAG
    with pytest.raises(ValueError):
        si.dockerfile_text("2.7")


def test_sandbox_build_cli_rejects_an_unpinned_python(capsys):
    from aegis.cli import main
    assert main(["sandbox", "build", "--python", "3.9"]) == 2
    assert "no pinned base" in capsys.readouterr().out
