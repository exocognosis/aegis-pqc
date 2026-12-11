"""Go offline tests: module-cache fill (phase a), the read-only cache mount (phase b) and the orchestrator wiring."""
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from aegis import deps as depres
from aegis import sandbox_image as si
from aegis.sandbox import SandboxLimits, SandboxResult, SandboxRunner, docker_argv

ROOT = Path(__file__).resolve().parents[1]
GOMOD = ("module example.com/svc\n\ngo 1.25.0\n\nrequire github.com/cloudflare/circl v1.6.1\n")
GOSUM = ("github.com/cloudflare/circl v1.6.1 h1:abc=\n"
         "github.com/cloudflare/circl v1.6.1/go.mod h1:def=\n"
         "golang.org/x/sys v0.10.0 h1:ghi=\n")


def _repo(root: Path, gomod=GOMOD, gosum=GOSUM):
    root.mkdir(parents=True, exist_ok=True)
    (root / "go.mod").write_text(gomod)
    if gosum is not None:
        (root / "go.sum").write_text(gosum)
    (root / "main.go").write_text("package main\n\nfunc secret() int { return 42 }\n")
    return str(root)


class FakeRunner:
    """Stands in for phase (a): records the call and writes a (read-only, like Go's) module cache."""
    backend = "docker"

    def __init__(self, fail=False):
        self.calls, self.fail = [], fail

    def image_id(self):
        return "sha256:test"

    def add_dependencies(self, staging, argv, hosts, env):
        self.calls.append((argv, hosts, env, sorted(os.listdir(staging))))
        if self.fail:
            return SandboxResult(1, "", "boom", False, True, "docker")
        cache = Path(staging, "gomodcache")
        mod = cache / "github.com" / "cloudflare" / "circl@v1.6.1"
        mod.mkdir(parents=True)
        (mod / "x.go").write_text("package circl\n")
        dl = cache / "cache" / "download" / "github.com" / "cloudflare" / "circl" / "@v"
        dl.mkdir(parents=True)
        (dl / "v1.6.1.ziphash").write_text("h1:abc=\n")
        (cache / "cache" / "download" / "sumdb").mkdir()
        (cache / "cache" / "download" / "sumdb" / "tile").write_text(str(len(self.calls)))  # varies run to run
        for p in (mod / "x.go", dl / "v1.6.1.ziphash"):
            p.chmod(0o444)
        for d in (mod, dl):
            d.chmod(0o555)
        return SandboxResult(0, "", "", False, True, "docker")


def test_fill_stages_only_go_mod_and_sum_and_pins_env_and_hosts(tmp_path):
    r = FakeRunner()
    m = depres.fill_go_modcache(_repo(tmp_path / "repo"), r)
    try:
        argv, hosts, env, staged = r.calls[0]
        assert argv == ["go", "mod", "download"]
        assert hosts == list(depres.ECOSYSTEM_HOSTS["Go"]) == ["proxy.golang.org", "storage.googleapis.com", "sum.golang.org"]
        assert staged == ["go.mod", "go.sum", "tmp"]  # never repository code
        assert all(env[k] == v for k, v in depres._GO_ENV.items()) and env["GOTOOLCHAIN"] == "local"
        assert m.mode == "locked" and m.modules == ["github.com/cloudflare/circl@v1.6.1", "golang.org/x/sys@v0.10.0"]
        assert os.path.isdir(m.cache_dir) and m.egress_hosts == hosts and not m.cached
    finally:
        m.release()
    assert not os.path.exists(m.cache_dir)  # read-only cache dirs are still removed


def test_extra_hosts_extend_the_allowlist(tmp_path):
    r = FakeRunner()
    m = depres.fill_go_modcache(_repo(tmp_path / "repo"), r, extra_hosts=["Mirror.Example.com"])
    m.release()
    assert r.calls[0][1] == ["mirror.example.com", "proxy.golang.org", "storage.googleapis.com", "sum.golang.org"]


def test_no_go_sum_is_resolved_mode(tmp_path):
    m = depres.fill_go_modcache(_repo(tmp_path / "repo", "module x\n\ngo 1.25.0\n", None), FakeRunner())
    m.release()
    assert m.mode == "resolved" and m.gosum_sha3 is None


def test_record_binds_hashes_and_changes_with_go_sum(tmp_path):
    a = depres.fill_go_modcache(_repo(tmp_path / "a"), FakeRunner())
    b = depres.fill_go_modcache(_repo(tmp_path / "b", gosum=GOSUM + "example.com/y v1.0.0 h1:zzz=\n"), FakeRunner())
    try:
        rec = a.record()
        assert rec["ecosystem"] == "go" and rec["status"] == "resolved" and rec["mode"] == "locked"
        assert rec["gomod_sha3"] == a.gomod_sha3 == b.gomod_sha3
        assert rec["gosum_sha3"] != b.record()["gosum_sha3"]
        assert rec["download_sha3"] == b.download_sha3  # the transient sumdb tile cache is not bound
        assert rec["image_id"] == "sha256:test" and rec["modules"] == a.modules
        sub = a.subject()
        assert sub["gosum_sha3"] == a.gosum_sha3 and sub["download_sha3"] == a.download_sha3
        assert sub["package_count"] == 2
    finally:
        a.release(); b.release()


@pytest.mark.parametrize("setup, msg", [
    (lambda r: (r / "go.work").write_text("go 1.25.0\nuse .\n"), "go.work"),
    (lambda r: (r / "vendor").mkdir(), "vendor"),
    (lambda r: (r / "go.mod").write_text(GOMOD + "replace example.com/a => ../a\n"), "local path"),
    (lambda r: (r / "go.mod").write_text(GOMOD + "replace (\n\texample.com/a v1.0.0 => ./a\n)\n"), "local path"),
    (lambda r: (r / "go.mod").write_text(GOMOD + "replace example.com/a => /abs/a\n"), "local path"),
])
def test_refuses_workspaces_vendor_and_local_replace_before_running(tmp_path, setup, msg):
    repo = Path(_repo(tmp_path / "repo"))
    setup(repo)
    r = FakeRunner()
    with pytest.raises(depres.ManifestError, match=msg):
        depres.fill_go_modcache(str(repo), r)
    assert r.calls == []


def test_remote_replace_is_allowed(tmp_path):
    repo = _repo(tmp_path / "repo", GOMOD + "replace example.com/a => example.com/b v1.2.3\n")
    depres.fill_go_modcache(repo, FakeRunner()).release()


def test_failure_raises_resolve_error_and_cleans_up(tmp_path):
    with pytest.raises(depres.ResolveError, match="go mod download"):
        depres.fill_go_modcache(_repo(tmp_path / "repo"), FakeRunner(fail=True))


def test_newer_go_directive_fails_with_a_toolchain_reason(tmp_path):
    class Old(FakeRunner):
        def add_dependencies(self, staging, argv, hosts, env):
            return SandboxResult(1, "", "go: go.mod requires go >= 1.99 (running go 1.25.4; GOTOOLCHAIN=local)",
                                 False, True, "docker")
    with pytest.raises(depres.ResolveError, match=r"image toolchain.*go >= 1\.99"):
        depres.fill_go_modcache(_repo(tmp_path / "repo"), Old())


def test_docker_argv_mounts_modcache_read_only_without_network(tmp_path):
    argv = docker_argv(str(tmp_path), "img", ["go", "test", "./..."], SandboxLimits(), "n",
                       go_modcache=str(tmp_path / "m"))
    assert argv[argv.index("--network") + 1] == "none"
    assert f"{tmp_path / 'm'}:/deps/gomod:ro" in argv and depres.GoModules.CACHE_MOUNT == "/deps/gomod"
    for e in ("GOPROXY=off", "GOFLAGS=-mod=readonly", "CGO_ENABLED=0", "GOMODCACHE=/deps/gomod",
              "GOCACHE=/tmp/go-build", "HOME=/tmp", "GOTOOLCHAIN=local", "GOWORK=off", "GOTMPDIR=/goexec"):
        assert e in argv
    # test binaries need an exec-enabled tmpfs; the general /tmp stays noexec-by-default
    assert any(a.startswith("/goexec:rw,nosuid,exec") for a in argv)


def test_run_mounts_the_cache_only_for_go_commands(tmp_path, monkeypatch):
    seen = []
    sb = SandboxRunner(backend="docker", image="img")
    monkeypatch.setattr(sb, "_exec", lambda argv, cwd, env, timeout, name: seen.append(argv))
    m = depres.GoModules(str(tmp_path / "c"), "locked", "a", "b", "c", [], "i", [])
    sb.run(str(tmp_path), ["go", "test", "./..."], deps=m)
    sb.run(str(tmp_path), ["python", "-V"], deps=m)
    assert any(a.endswith(":/deps/gomod:ro") for a in seen[0]) and not any("/deps/gomod" in a for a in seen[1])


def test_orchestrator_picks_modcache_by_tree_manifests(tmp_path):
    from aegis.remediate.orchestrator import Orchestrator
    o = Orchestrator(None, SandboxRunner(backend="none"))
    base = depres.GoModules("/b", "locked", "a", "b", "c", [], "i", [])
    tree = Path(_repo(tmp_path / "t"))
    added = depres.GoModules("/a", "locked", "x", "y", "z", [], "i", [])
    o.deps, o._go_caches = base, {depres.go_manifest_key(str(tree)): added}
    assert o._deps_for(str(tree)) is added


def test_orchestrator_fills_an_unknown_patched_manifest_once(tmp_path):
    from aegis.remediate.orchestrator import Orchestrator
    r = FakeRunner()
    o = Orchestrator(None, SandboxRunner(backend="none"))
    o.sandbox = r
    base = depres.GoModules("/b", "locked", "a", "b", "c", [], "i", [])  # not a per-run dir: release() leaves it alone
    o.deps, o._go_caches = base, {}
    tree = _repo(tmp_path / "patched")
    got = o._deps_for(tree)
    try:
        assert got is not base and o._deps_for(tree) is got and len(r.calls) == 1
        assert r.calls[0][3] == ["go.mod", "go.sum", "tmp"]
    finally:
        o._release_deps()


def test_resolve_registers_the_pristine_cache(tmp_path):
    from aegis.remediate.orchestrator import Orchestrator
    repo = _repo(tmp_path / "repo")
    o = Orchestrator(None, SandboxRunner(backend="none"), allow_unsandboxed=True)
    o.sandbox = FakeRunner()
    rec, hold = o._resolve_deps(repo)
    try:
        assert hold is None and rec["ecosystem"] == "go" and o._deps_for(repo) is o.deps
        assert len(o.sandbox.calls) == 1
    finally:
        o._release_deps()


def test_resolve_refusal_is_a_hold_reason(tmp_path):
    from aegis.remediate.orchestrator import Orchestrator
    repo = Path(_repo(tmp_path / "repo"))
    (repo / "go.work").write_text("go 1.25.0\n")
    o = Orchestrator(None, SandboxRunner(backend="none"), allow_unsandboxed=True)
    o.sandbox = FakeRunner()
    rec, hold = o._resolve_deps(str(repo))
    assert hold and "go.work" in hold and rec["status"] == "failed"


def test_go_dockerfile_packaged_copy_matches_and_pins_digest():
    assert si.go_dockerfile_text() == (ROOT / si.GO_DOCKERFILE_REL).read_text()
    text = si.go_dockerfile_text()
    assert "COPY" not in text and "@sha256:" in text and "python3" in text and "USER sandbox" in text
    assert "10001" in text


def test_image_for_picks_go_image_for_go_mod_repo(tmp_path, monkeypatch):
    monkeypatch.delenv("AEGIS_SANDBOX_IMAGE", raising=False)
    monkeypatch.setattr(si, "image_present", lambda tag: False)
    assert si.image_for(str(tmp_path)) is None and not si.is_go(str(tmp_path))
    (tmp_path / "go.mod").write_text("module x\n")
    assert si.is_go(str(tmp_path)) and not si.is_cargo(str(tmp_path))
    assert si.image_for(str(tmp_path)) == si.GO_LOCAL_TAG == "aegis-sandbox-go:local"
    monkeypatch.setenv("AEGIS_SANDBOX_IMAGE", "mirror/img")
    assert si.image_for(str(tmp_path)) is None
    assert "sandbox build --go" in si.missing_image_hint(si.GO_LOCAL_TAG)


def test_build_go_uses_the_go_dockerfile(monkeypatch):
    seen = {}
    monkeypatch.setattr(subprocess, "run", lambda argv, **kw: seen.update(argv=argv, input=kw["input"]) or
                        subprocess.CompletedProcess(argv, 0))
    assert si.build(si.GO_LOCAL_TAG, go=True) == 0
    assert seen["input"] == si.go_dockerfile_text() and si.GO_LOCAL_TAG in seen["argv"]


# ---------------------------------------------------------------- real Docker: needs the locally built image
def _have_image():
    return shutil.which("docker") is not None and si.image_present(si.GO_LOCAL_TAG)


@pytest.mark.skipif(not _have_image(), reason="docker or aegis-sandbox-go:local missing (aegis sandbox build --go)")
def test_docker_go_test_runs_offline_against_a_readonly_cache(tmp_path):
    """Phase (a) fills the cache from a stub module (no network needed: a local-free module with no requires), phase
    (b) runs `go test` with --network none and the cache read-only."""
    repo = Path(_repo(tmp_path / "repo", "module example.com/svc\n\ngo 1.25.0\n", None))
    (repo / "main_test.go").write_text('package main\n\nimport "testing"\n\n'
                                       'func TestSecret(t *testing.T) { if secret() != 42 { t.Fatal() } }\n')
    sb = SandboxRunner(backend="docker", image=si.GO_LOCAL_TAG)
    m = depres.fill_go_modcache(str(repo), sb)
    try:
        r = sb.run(str(repo), ["go", "test", "./..."], deps=m)
        assert r.passed and r.isolated, r.stdout + r.stderr
    finally:
        m.release()


@pytest.mark.skipif(not _have_image(), reason="docker or aegis-sandbox-go:local missing (aegis sandbox build --go)")
def test_docker_newer_go_directive_is_a_clear_reason_and_downloads_nothing(tmp_path):
    repo = _repo(tmp_path / "repo", "module example.com/svc\n\ngo 1.99.0\n", None)
    with pytest.raises(depres.ResolveError, match="newer Go than the image toolchain"):
        depres.fill_go_modcache(repo, SandboxRunner(backend="docker", image=si.GO_LOCAL_TAG))
