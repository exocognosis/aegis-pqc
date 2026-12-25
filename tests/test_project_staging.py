"""Staging for a project inside a larger repository: only the manifests cargo reads, in-repository path dependencies,
commit-locked git sources (opt-in per host) and in-repository Go `replace` targets."""
from pathlib import Path

import pytest

from aegis import deps as depres
from aegis.sandbox import SandboxLimits, SandboxResult, docker_argv

SHA = "a" * 40
CRATES = 'source = "registry+https://github.com/rust-lang/crates.io-index"\n'


def _crate(d: Path, name: str, extra: str = ""):
    (d / "src").mkdir(parents=True, exist_ok=True)
    (d / "Cargo.toml").write_text(f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2021"\n{extra}')


def _lock(*sources):
    return "version = 3\n" + "".join(f'\n[[package]]\nname = "p{i}"\nversion = "1.0.0"\nsource = "{s}"\n'
                                     for i, s in enumerate(sources))


def _staged(repo, tmp_path, **kw):
    st = tmp_path / "stage"
    st.mkdir()
    depres._stage_cargo(str(repo), str(st), **kw)
    return sorted(str(p.relative_to(st)) for p in st.rglob("Cargo.*"))


def test_excluded_and_unrelated_projects_are_not_staged_or_refused(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "Cargo.toml").write_text('[workspace]\nmembers = ["apps/*"]\nexclude = ["apps/server"]\n')
    _crate(repo / "apps/client", "client")
    _crate(repo / "apps/server", "server", '[dependencies]\nx = { git = "https://example.com/x", tag = "v1" }\n')
    _crate(repo / "contracts/c", "c", '[dependencies]\nx = { git = "https://example.com/x" }\n')
    assert _staged(repo, tmp_path) == ["Cargo.toml", "apps/client/Cargo.toml"]


def test_project_subdirectory_follows_path_dependencies_and_their_workspace_root(tmp_path):
    repo = tmp_path / "repo"
    (repo / "rust/main").mkdir(parents=True)
    (repo / "rust/main/Cargo.toml").write_text('[workspace]\nmembers = ["base"]\n')
    (repo / "rust/main/Cargo.lock").write_text(_lock())
    _crate(repo / "rust/main/base", "base", '[dependencies]\nlib = { path = "../../other/lib" }\n')
    (repo / "rust/other").mkdir()
    (repo / "rust/other/Cargo.toml").write_text('[workspace]\nmembers = ["lib", "unused"]\n')
    _crate(repo / "rust/other/lib", "lib")
    _crate(repo / "rust/other/unused", "unused")
    assert _staged(repo, tmp_path, project="rust/main") == [
        "rust/main/Cargo.lock", "rust/main/Cargo.toml", "rust/main/base/Cargo.toml", "rust/other/Cargo.toml",
        "rust/other/lib/Cargo.toml"]


def test_project_path_must_stay_inside_the_repository(tmp_path):
    _crate(tmp_path / "repo", "demo")
    with pytest.raises(depres.ManifestError, match="inside the repository"):
        _staged(tmp_path / "repo", tmp_path, project="../elsewhere")


GOOD = f"git+https://github.com/o/r?rev=abc#{SHA}"


def _git_repo(tmp_path, source, spec='git = "https://github.com/o/r", rev = "abc"'):
    repo = tmp_path / "repo"
    _crate(repo, "demo", f"[dependencies]\nx = {{ {spec} }}\n")
    if source:
        (repo / "Cargo.lock").write_text(_lock(source))
    return repo


def test_commit_locked_git_source_is_allowed_only_for_a_named_host(tmp_path):
    repo = _git_repo(tmp_path, GOOD)
    assert _staged(repo, tmp_path, git_hosts=("github.com",)) == ["Cargo.lock", "Cargo.toml"]


@pytest.mark.parametrize("source, hosts, msg", [
    (GOOD, (), "not from crates.io"),
    (GOOD, ("gitlab.com",), "github.com"),
    (None, ("github.com",), "needs a committed Cargo.lock"),
    ("git+https://github.com/o/r?rev=abc#abc123", ("github.com",), "full commit"),
    (f"git+https://github.com/o/r?rev=abc#{SHA[:-1]}Z", ("github.com",), "full commit"),
    (f"git+http://github.com/o/r#{SHA}", ("github.com",), "https"),
    (f"git+ssh://git@github.com/o/r#{SHA}", ("github.com",), "https"),
    (f"git+https://github.com.evil.example/o/r#{SHA}", ("github.com",), "github.com.evil.example"),
    (f"git+https://github.com@evil.example/o/r#{SHA}", ("github.com",), "https"),
    ("registry+https://evil.example/index", ("github.com",), "other than crates.io"),
])
def test_git_sources_are_refused_unless_pinned_https_and_allowlisted(tmp_path, source, hosts, msg):
    with pytest.raises(depres.ManifestError, match=msg):
        _staged(_git_repo(tmp_path, source), tmp_path, git_hosts=hosts)


def test_git_source_in_a_patch_table_is_refused_by_default(tmp_path):
    repo = tmp_path / "repo"
    _crate(repo, "demo", '[patch.crates-io]\nx = { git = "https://github.com/o/r" }\n')
    with pytest.raises(depres.ManifestError, match="not from crates.io"):
        _staged(repo, tmp_path)


class Runner:
    backend = "docker"

    def __init__(self):
        self.calls = []

    def image_id(self):
        return "sha256:test"

    def add_dependencies(self, staging, argv, hosts, env):
        self.calls.append((argv, hosts))
        if argv[:2] == ["cargo", "vendor"]:
            (Path(staging) / "vendor" / "x-1.0.0").mkdir(parents=True)
            (Path(staging) / "vendor" / "x-1.0.0" / "Cargo.toml").write_text("[package]\n")
            if "--locked" not in argv:
                lock = next(Path(staging).rglob("Cargo.lock"))
                lock.write_text(lock.read_text() + "# updated\n")
        return SandboxResult(0, "", "", False, True, "docker")


def test_vendor_project_binds_git_sources_and_replaces_each_one(tmp_path):
    repo = _git_repo(tmp_path / "x", GOOD)
    (tmp_path / "x/repo").rename(tmp_path / "x/p")
    r = Runner()
    v = depres.vendor_cargo(str(tmp_path / "x"), r, project="p", git_hosts=("github.com",))
    argv, hosts = r.calls[0]
    assert argv[argv.index("--manifest-path") + 1] == "p/Cargo.toml" and "--locked" in argv
    assert "github.com" in hosts
    args = v.cargo_args(True)
    key = 'source."git+https://github.com/o/r?rev=abc"'
    assert f'{key}.git="https://github.com/o/r"' in args and f'{key}.rev="abc"' in args
    assert f'{key}.replace-with="aegis-vendored"' in args
    assert v.record()["git_sources"] == [GOOD] and v.subject()["git_sources"] == [GOOD]
    v.release()
    assert repo is not None


def test_unlocked_vendor_returns_the_updated_lockfile(tmp_path):
    repo = tmp_path / "repo"
    _crate(repo, "demo")
    (repo / "Cargo.lock").write_text(_lock())
    r = Runner()
    v = depres.vendor_cargo(str(repo), r, locked=False)
    assert "--locked" not in r.calls[0][0] and v.lock_text.endswith("# updated\n")
    assert v.mode == "relocked" and "git_sources" not in v.record()
    v.release()


GOMOD = "module example.com/a\n\ngo 1.26\n\nreplace example.com/sdk => ../sdk\n"


def test_go_project_with_in_repository_replace(tmp_path):
    repo = tmp_path / "repo"
    for d, text in (("node", GOMOD), ("sdk", "module example.com/sdk\n")):
        (repo / d).mkdir(parents=True)
        (repo / d / "go.mod").write_text(text)
        (repo / d / "secret.go").write_text("package x\n")
    seen = {}

    class Go(Runner):
        def add_dependencies(self, staging, argv, hosts, env):
            seen["files"] = sorted(str(p.relative_to(staging)) for p in Path(staging).rglob("*") if p.is_file())
            seen["argv"] = argv
            return SandboxResult(0, "", "", False, True, "docker")
    m = depres.fill_go_modcache(str(repo), Go(), project="node", local_replace=True)
    assert seen["files"] == ["node/go.mod", "sdk/go.mod"] and seen["argv"] == ["go", "-C", "node", "mod", "download"]
    m.release()
    with pytest.raises(depres.ManifestError, match="local path"):
        depres.fill_go_modcache(str(repo), Go(), project="node")
    (repo / "node/go.mod").write_text(GOMOD.replace("../sdk", "../../outside"))
    with pytest.raises(depres.ManifestError, match="outside the repository"):
        depres.fill_go_modcache(str(repo), Go(), project="node", local_replace=True)


def test_sandbox_argv_takes_a_workdir_and_environment(tmp_path):
    a = docker_argv(str(tmp_path), "img", ["cargo", "test"], SandboxLimits(), "n", workdir="rust/main",
                    env={"GODEBUG": "tlsmlkem=0"})
    assert a[a.index("-w") + 1] == "/work/rust/main" and "GODEBUG=tlsmlkem=0" in a and "none" in a
    with pytest.raises(ValueError):
        docker_argv(str(tmp_path), "img", ["cargo"], SandboxLimits(), "n", workdir="../up")


def test_cargo_failure_reason_names_the_last_cause():
    r = SandboxResult(101, "", "error: failed to sync\n\nCaused by:\n  unable to update x\n\nCaused by:\n  no space\n", False, True, "docker")
    assert depres.failure_reason(r, "") == "error: failed to sync: no space"


# ------------------------------------------------------------------ one crate version from two sources

class _Clash:
    """`cargo vendor` refuses, `cargo fetch` fills CARGO_HOME (the staging directory's tmp/cargo)."""
    backend = "docker"

    def __init__(self, error="error: failed to sync\n\nCaused by:\n  found duplicate version of package `fh v0.8.0`"):
        self.error, self.ran = error, []

    def image_id(self):
        return "sha256:t"

    def add_dependencies(self, staging, argv, hosts, env):
        self.ran.append(argv)
        if argv[1] == "vendor":
            return SandboxResult(101, "", self.error, False, True, "docker")
        home = Path(staging) / "tmp/cargo"
        for rel in ("registry/src/idx/fh-0.8.0/lib.rs", "git/checkouts/r-1/abc/lib.rs", "git/checkouts/r-1/abc/.git/HEAD",
                    "config.toml", ".package-cache"):
            (home / rel).parent.mkdir(parents=True, exist_ok=True)
            (home / rel).write_text(rel)
        (home / "git/checkouts/r-1/abc/gone").symlink_to("nowhere")
        return SandboxResult(0, "", "", False, True, "docker")


def test_duplicate_versions_fall_back_to_cargos_own_cache(tmp_path):
    repo, runner = _git_repo(tmp_path, GOOD), _Clash()
    v = depres.vendor_cargo(str(repo), runner, git_hosts=("github.com",))
    try:
        assert [a[:3] for a in runner.ran] == [["cargo", "vendor", "--locked"], ["cargo", "fetch", "--locked"]]
        assert sorted(p.name for p in Path(v.cargo_home).iterdir()) == ["git", "registry"]  # no cargo configuration kept
        assert v.vendor_dir.endswith("registry/src/idx") and v.cargo_args(True) == ["--offline"]
        assert v.crates == ["p0-1.0.0"] and v.record()["layout"] == v.subject()["layout"] == "cargo-home"
        argv = docker_argv(str(repo), "img", ["cargo"], SandboxLimits(), "n", cargo_vendor=v.vendor_dir, cargo_home=v.cargo_home)
        assert f"{v.cargo_home}:/deps/cargo:ro" in argv and "CARGO_HOME=/deps/cargo" in argv
        assert not any("/deps/vendor" in a for a in argv)
        lock, before = (repo / "Cargo.lock").read_bytes(), v.vendor_sha3
        assert depres._keep_cargo_home(v.cargo_home, lock)[1] == before
        (Path(v.cargo_home) / "git/checkouts/r-1/abc/.git/HEAD").write_text("other")
        assert depres._keep_cargo_home(v.cargo_home, lock)[1] == before
        (Path(v.cargo_home) / "git/checkouts/r-1/abc/lib.rs").write_text("other")
        assert depres._keep_cargo_home(v.cargo_home, lock)[1] != before
    finally:
        v.release()
    assert not Path(v.cargo_home).exists()


def test_other_vendor_failures_do_not_fall_back(tmp_path):
    runner = _Clash("error: no space")
    with pytest.raises(depres.ResolveError, match="no space"):
        depres.vendor_cargo(str(_git_repo(tmp_path, GOOD)), runner, git_hosts=("github.com",))
    assert len(runner.ran) == 1


def test_targets_declared_by_name_only_get_a_stub_where_cargo_looks(tmp_path):
    repo = tmp_path / "repo"
    _crate(repo, "demo", '[[test]]\nname = "it"\nrequired-features = ["x"]\n[[bench]]\nname = "b"\nharness = false\n'
           '[[bin]]\nname = "tool"\n[[example]]\nname = "e"\npath = "demo/e.rs"\n[features]\nx = []\n')
    _staged(repo, tmp_path)
    st = tmp_path / "stage"
    assert {str(p.relative_to(st)) for p in st.rglob("*.rs")} == {
        "src/lib.rs", "tests/it.rs", "benches/b.rs", "src/bin/tool.rs", "demo/e.rs"}
    main = tmp_path / "main"
    _crate(main, "demo", '')
    m = main / "Cargo.toml"
    m.write_text(m.read_text().replace('name = "demo"', 'name = "demo"\ndefault-run = "demo"'))
    depres._stage_cargo(str(main), str(tmp_path / "stage2"))
    assert (tmp_path / "stage2/src/bin/demo.rs").exists()
    _crate(tmp_path / "bad", "demo", '[[test]]\nname = "../../x"\n')
    with pytest.raises(depres.ManifestError):
        depres._stage_cargo(str(tmp_path / "bad"), str(tmp_path / "stage"))
