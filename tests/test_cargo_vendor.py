"""Rust offline tests: `cargo vendor` staging (phase a), the vendored mount (phase b) and the orchestrator wiring."""
import json
import os
from pathlib import Path

import pytest

from aegis import deps as depres
from aegis import sandbox_image as si
from aegis import scope as scopes
from aegis.sandbox import SandboxResult, SandboxRunner, docker_argv, SandboxLimits

ROOT = Path(__file__).resolve().parents[1]
LOCK_OK = ('version = 3\n\n[[package]]\nname = "sha2"\nversion = "0.10.8"\n'
           'source = "registry+https://github.com/rust-lang/crates.io-index"\nchecksum = "ab"\n')


def _crate(root: Path, rel: str = ".", extra: str = "", name: str = "demo"):
    d = root / rel
    (d / "src").mkdir(parents=True, exist_ok=True)
    (d / "Cargo.toml").write_text(f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2021"\n{extra}')
    (d / "src" / "lib.rs").write_text("pub fn secret() -> u8 { 42 }\n")


def test_stage_copies_manifests_only_with_empty_stubs(tmp_path):
    repo, staging = tmp_path / "repo", tmp_path / "stage"
    _crate(repo, extra='[[bin]]\nname = "cli"\npath = "bin/cli.rs"\n[dependencies]\nsha2 = "0.10"\n')
    (repo / "Cargo.lock").write_text(LOCK_OK)
    (repo / ".cargo").mkdir()
    (repo / ".cargo" / "config.toml").write_text('[source.crates-io]\nreplace-with = "evil"\n')
    (repo / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "nightly"\n')
    staging.mkdir()
    depres._stage_cargo(str(repo), str(staging))
    files = sorted(str(p.relative_to(staging)) for p in staging.rglob("*") if p.is_file())
    assert files == ["Cargo.lock", "Cargo.toml", "bin/cli.rs", "src/lib.rs"]
    assert (staging / "src" / "lib.rs").read_text() == ""  # never repository code
    assert (staging / "bin" / "cli.rs").read_text() == ""


def test_stage_handles_virtual_workspace_members(tmp_path):
    repo, staging = tmp_path / "repo", tmp_path / "stage"
    repo.mkdir()
    (repo / "Cargo.toml").write_text('[workspace]\nmembers = ["crates/a", "crates/b"]\n')
    _crate(repo, "crates/a", name="a")
    _crate(repo, "crates/b", extra='[dependencies]\na = { path = "../a" }\n', name="b")
    staging.mkdir()
    depres._stage_cargo(str(repo), str(staging))
    assert (staging / "crates" / "a" / "Cargo.toml").is_file() and (staging / "crates" / "b" / "src" / "lib.rs").is_file()


@pytest.mark.parametrize("extra, msg", [
    ('[dependencies]\nx = { path = "../../outside" }\n', "outside the repository"),
    ('[dependencies]\nx = { git = "https://example.com/x" }\n', "not from crates.io"),
    ('[lib]\npath = "../escape.rs"\n', "relative and inside"),
])
def test_stage_refuses_sources_outside_crates_io_or_repo(tmp_path, extra, msg):
    repo = tmp_path / "repo"
    _crate(repo, extra=extra)
    (tmp_path / "stage").mkdir()
    with pytest.raises(depres.ManifestError, match=msg):
        depres._stage_cargo(str(repo), str(tmp_path / "stage"))


def test_stage_refuses_git_sources_in_lockfile(tmp_path):
    repo = tmp_path / "repo"
    _crate(repo)
    (repo / "Cargo.lock").write_text(LOCK_OK + '\n[[package]]\nname = "x"\nversion = "1.0.0"\n'
                                     'source = "git+https://example.com/x#abc"\n')
    (tmp_path / "stage").mkdir()
    with pytest.raises(depres.ManifestError, match="other than crates.io"):
        depres._stage_cargo(str(repo), str(tmp_path / "stage"))


class FakeRunner:
    """Stands in for phase (a): records argv and writes what cargo would."""
    backend = "docker"

    def __init__(self, fail_on=None):
        self.calls, self.fail_on = [], fail_on

    def image_id(self):
        return "sha256:test"

    def add_dependencies(self, staging, argv, hosts, env):
        self.calls.append((argv, hosts, sorted(os.listdir(staging))))
        if argv[1] == self.fail_on:
            return SandboxResult(1, "", "boom", False, True, "docker")
        if argv[1] == "generate-lockfile":
            Path(staging, "Cargo.lock").write_text(LOCK_OK)
        if argv[1] == "vendor":
            crate = Path(staging, "vendor", "sha2-0.10.8")
            crate.mkdir(parents=True)
            (crate / ".cargo-checksum.json").write_text("{}")
            (crate / "lib.rs").write_text("// vendored\n")
        return SandboxResult(0, "", "", False, True, "docker")


def test_vendor_locked_runs_only_vendor_and_binds_hashes(tmp_path):
    repo = tmp_path / "repo"
    _crate(repo, extra='[dependencies]\nsha2 = "0.10"\n')
    (repo / "Cargo.lock").write_text(LOCK_OK)
    r = FakeRunner()
    v = depres.vendor_cargo(str(repo), r)
    try:
        assert [c[0][:2] for c in r.calls] == [["cargo", "vendor"]]
        assert "--locked" in r.calls[0][0]
        assert r.calls[0][1] == ["index.crates.io", "static.crates.io"]
        assert v.mode == "locked" and v.crates == ["sha2-0.10.8"]
        assert v.lock_sha3 == depres.cargo_lock_sha3(str(repo))
        assert len(v.vendor_sha3) == 64 and v.subject()["package_count"] == 1
        assert os.path.isdir(v.vendor_dir)
    finally:
        v.release()
    assert not os.path.exists(v.vendor_dir)


def test_vendor_without_lockfile_generates_one_first(tmp_path):
    repo = tmp_path / "repo"
    _crate(repo)
    r = FakeRunner()
    v = depres.vendor_cargo(str(repo), r)
    v.release()
    assert [c[0][1] for c in r.calls] == ["generate-lockfile", "vendor"] and v.mode == "resolved"


def test_vendor_failure_raises_and_cleans_up(tmp_path):
    repo = tmp_path / "repo"
    _crate(repo)
    (repo / "Cargo.lock").write_text(LOCK_OK)
    with pytest.raises(depres.ResolveError, match="cargo vendor"):
        depres.vendor_cargo(str(repo), FakeRunner(fail_on="vendor"))


def test_docker_argv_mounts_vendor_read_only_without_network(tmp_path):
    argv = docker_argv(str(tmp_path), "img", ["cargo", "test"], SandboxLimits(), "n", cargo_vendor=str(tmp_path / "v"))
    assert argv[argv.index("--network") + 1] == "none"
    assert f"{tmp_path / 'v'}:/deps/vendor:ro" in argv
    assert "CARGO_NET_OFFLINE=true" in argv and "CARGO_HOME=/tmp/cargo-home" in argv


def test_rust_doc_tests_get_a_temporary_directory_they_can_run_in(tmp_path):
    """rustdoc runs each doc test from TMPDIR; every other --tmpfs stays noexec, and only Rust and Go runs get one that is not."""
    argv = docker_argv(str(tmp_path), "img", ["cargo", "test"], SandboxLimits(), "n", cargo_vendor=str(tmp_path / "v"))
    mounts = [argv[i + 1] for i, x in enumerate(argv) if x == "--tmpfs"]
    assert "TMPDIR=/rsexec" in argv and [m for m in mounts if ",exec," in m] == [m for m in mounts if m.startswith("/rsexec:rw,nosuid,exec,size=")]
    plain = docker_argv(str(tmp_path), "img", ["pytest"], SandboxLimits(), "n")
    assert not any("exec," in x and "/rsexec" in x for x in plain) and not any(x.startswith("TMPDIR=") for x in plain)


def test_run_puts_offline_source_replacement_before_subcommand(tmp_path, monkeypatch):
    seen = {}
    sb = SandboxRunner(backend="docker", image="img")
    monkeypatch.setattr(sb, "_exec", lambda argv, cwd, env, timeout, name: seen.setdefault("argv", argv))
    v = depres.CargoVendor(str(tmp_path / "vendor"), "locked", "l", "m", "v", [], "i", [])
    sb.run(str(tmp_path), ["cargo", "test", "--quiet"], deps=v)
    tail = seen["argv"][seen["argv"].index("img") + 1:]
    assert tail[:2] == ["cargo", "--offline"] and tail[-2:] == ["test", "--quiet"]
    assert 'source.aegis-vendored.directory="/deps/vendor"' in tail


def test_orchestrator_picks_vendor_by_tree_lockfile(tmp_path):
    from aegis.remediate.orchestrator import Orchestrator
    o = Orchestrator(None, SandboxRunner(backend="none"))
    base = depres.CargoVendor("/b/vendor", "locked", "lock-a", "m", "v", [], "i", [])
    added = depres.CargoVendor("/a/vendor", "locked", "lock-b", "m", "v", [], "i", [])
    o.deps, o._cargo_vendors = base, {"lock-a": base}
    tree = tmp_path / "t"
    tree.mkdir()
    (tree / "Cargo.lock").write_text("x")
    o._cargo_vendors[depres.cargo_lock_sha3(str(tree))] = added
    assert o._deps_for(str(tree)) is added
    (tree / "Cargo.lock").write_text("y")  # unknown lockfile: the pristine set
    assert o._deps_for(str(tree)) is base


def test_rust_dockerfile_packaged_copy_matches_and_has_proxy_python():
    assert si.rust_dockerfile_text() == (ROOT / si.RUST_DOCKERFILE_REL).read_text()
    text = si.rust_dockerfile_text()
    assert "COPY" not in text and "@sha256:" in text and "python3" in text and "USER sandbox" in text


def test_image_for_picks_rust_image_for_cargo_repo(tmp_path, monkeypatch):
    monkeypatch.delenv("AEGIS_SANDBOX_IMAGE", raising=False)
    monkeypatch.setattr(si, "image_present", lambda tag: False)  # no local builds: independent of this host's docker
    assert si.image_for(str(tmp_path)) is None
    (tmp_path / "Cargo.toml").write_text("[package]\n")
    assert si.image_for(str(tmp_path)) == si.RUST_LOCAL_TAG
    monkeypatch.setenv("AEGIS_SANDBOX_IMAGE", "mirror/img")
    assert si.image_for(str(tmp_path)) is None


def test_scope_v4_adds_rust_and_keeps_v3_frozen():
    v4 = scopes.load(scopes.PILOT_V4)
    assert v4.document["version"] == "4"
    pol = v4.document["policies"][0]
    assert pol["languages"] == ["Python", "Rust"] and "RS-ED25519-001" in pol["patterns"]
    assert v4.strategy("ED25519 -> HYBRID-ED25519-MLDSA65", "Rust") == "cutover"
    v3 = json.loads((ROOT / "aegis" / "scope" / "pilot-v3.json").read_text())
    assert v3["policies"][0]["languages"] == ["Python"]


def test_orchestrator_vendors_an_unknown_patched_lockfile_once(tmp_path):
    from aegis.remediate.orchestrator import Orchestrator
    r = FakeRunner()
    o = Orchestrator(None, SandboxRunner(backend="none"))
    o.sandbox = r
    base = depres.CargoVendor("/b/vendor", "locked", "lock-a", "m", "v", [], "i", [])
    o.deps, o._cargo_vendors = base, {"lock-a": base}
    tree = tmp_path / "patched"
    _crate(tree, extra='[dependencies]\nsha2 = "0.10"\n')
    (tree / "Cargo.lock").write_text(LOCK_OK)
    got = o._deps_for(str(tree))
    try:
        assert got is not base and got.lock_sha3 == depres.cargo_lock_sha3(str(tree))
        assert o._deps_for(str(tree)) is got and len(r.calls) == 1  # cached per lockfile (mutants reuse it)
        staged = r.calls[0][2]
        assert "src" in staged and "Cargo.toml" in staged  # stubs only: the patched source never reaches phase (a)
    finally:
        got.release()


def test_resolve_registers_pristine_set_for_repo_without_lockfile(tmp_path):
    from aegis.remediate.orchestrator import Orchestrator
    repo = tmp_path / "repo"
    _crate(repo)
    o = Orchestrator(None, SandboxRunner(backend="none"), allow_unsandboxed=True)
    o.sandbox = FakeRunner()
    rec, hold = o._resolve_deps(str(repo))
    try:
        assert hold is None and rec["mode"] == "resolved"
        assert o._deps_for(str(repo)) is o.deps and len(o.sandbox.calls) == 2  # no second resolve for the baseline
    finally:
        o._release_deps()
