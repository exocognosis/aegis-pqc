"""Each work item is judged by tests that cover it: its own language, project and crate (aegis/remediate/projects.py)."""
import os
from pathlib import Path

import pytest

from aegis import deps as depres
from aegis import sandbox_image as si
from aegis.remediate import projects as pj
from aegis.remediate.orchestrator import Orchestrator
from aegis.sandbox import SandboxLimits, SandboxResult, SandboxRunner

RS = ("use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey, Signature};\n"
      "pub fn sign(k: &SigningKey, m: &[u8]) -> Signature { k.sign(m) }\n"
      "pub fn check(k: &VerifyingKey, m: &[u8], s: &Signature) -> bool { k.verify(m, s).is_ok() }\n")
GO = ('package hook\n\nimport "crypto/ed25519"\n\nfunc Sign(k ed25519.PrivateKey, m []byte) []byte { return ed25519.Sign(k, m) }\n'
      "func Check(p ed25519.PublicKey, m, s []byte) bool { return ed25519.Verify(p, m, s) }\n")


def put(root: Path, files: dict):
    for rel, text in files.items():
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return root


def crate(name, deps='ed25519-dalek = "2"\n'):
    return f'[package]\nname = "{name}"\nversion = "0.1.0"\nedition = "2021"\n[dependencies]\n{deps}'


class Fake(SandboxRunner):
    """Records what would run; `fail` maps a word of the command to the output of a failing run."""
    def __init__(self, fail=None, **kw):
        super().__init__(backend="docker", image="img", **kw)
        self.fail, self.ran, self.added = fail or {}, [], []

    def image_id(self):
        return "sha256:test"

    def run(self, tree, cmd, deps=None, workdir="", **kw):
        self.ran.append(list(cmd))
        self.dirs = getattr(self, "dirs", []) + [workdir]
        for word, out in self.fail.items():
            if word in cmd:
                return SandboxResult(101, out, "", False, True, "docker")
        return SandboxResult(0, "1 passed\n", "", False, True, "docker")

    def add_dependencies(self, staging, argv, hosts, env):
        self.added.append((list(argv), list(hosts)))
        if "vendor" in argv:
            Path(staging, "vendor", "x-1.0.0").mkdir(parents=True)
        if "generate-lockfile" in argv:
            at = argv[argv.index("--manifest-path") + 1] if "--manifest-path" in argv else "Cargo.toml"
            Path(staging, at).with_name("Cargo.lock").write_text("version = 3\n")
        if "download" in argv:
            Path(staging, "gomodcache").mkdir(exist_ok=True)
        return SandboxResult(0, "", "", False, True, "docker")


def preflight(tmp_path, repo, sandbox, **kw):
    return Orchestrator(None, sandbox, **kw).preflight(str(repo), str(tmp_path / "pre"))


def verdicts(rep):
    return {i["directory"]: i["verdict"] for i in rep["items"]}


# -- the false READY
def test_rust_item_in_a_subfolder_is_not_judged_by_python_tests(tmp_path, aegis_home):
    repo = put(tmp_path / "r", {"scripts/test_publish.py": "def test_ok():\n    assert True\n",
                                "rust/Cargo.toml": '[workspace]\nmembers = ["api"]\n', "rust/Cargo.lock": "version = 3\n",
                                "rust/api/Cargo.toml": crate("api"), "rust/api/src/lib.rs": RS})
    sb = Fake(fail={"cargo": "error: could not compile"})
    rep = preflight(tmp_path, repo, sb)
    assert verdicts(rep)["rust/api/src"].startswith("HOLD - existing tests fail before any change")
    assert not any("pytest" in c for c in sb.ran)
    assert rep["test_command"] == ["cargo", "test", "--quiet", "--target-dir", "target"]
    assert rep["test_directory"] == "rust" and sb.dirs == ["rust"]
    assert sb.added[0][0][-1] == "vendor" and "rust/Cargo.toml" in sb.added[0][0]
    assert verdicts(preflight(tmp_path, repo, Fake()))["rust/api/src"] == "READY"


def test_root_package_widens_to_the_workspace_for_a_member(tmp_path, aegis_home):
    repo = put(tmp_path / "r", {"Cargo.toml": '[workspace]\nmembers = ["rpc"]\n' + crate("top", ""), "src/lib.rs": "",
                                "rpc/Cargo.toml": crate("rpc"), "rpc/src/lib.rs": RS})
    rep = preflight(tmp_path, repo, Fake())
    assert rep["test_command"] == ["cargo", "test", "--quiet", "--workspace", "--target-dir", "target"]
    (repo / "src" / "lib.rs").write_text(RS)
    (repo / "rpc" / "src" / "lib.rs").write_text("")
    assert "--workspace" not in preflight(tmp_path, repo, Fake())["test_command"]


def test_exclude_leaves_out_another_member_but_never_the_items_own_crate(tmp_path, aegis_home):
    repo = put(tmp_path / "r", {"Cargo.toml": '[workspace]\nmembers = ["rpc", "chain"]\n' + crate("top", ""), "src/lib.rs": "",
                                "rpc/Cargo.toml": crate("rpc"), "rpc/src/lib.rs": RS,
                                "chain/Cargo.toml": crate("chain", ""), "chain/src/lib.rs": ""})
    rep = preflight(tmp_path, repo, Fake(), test_exclude=["chain"])
    assert rep["test_command"] == ["cargo", "test", "--quiet", "--workspace", "--exclude", "chain", "--target-dir", "target"]
    assert verdicts(rep)["rpc/src"] == "READY"
    held = verdicts(preflight(tmp_path, repo, Fake(), test_exclude=["rpc"]))["rpc/src"]
    assert held.startswith("HOLD") and "--test-exclude names rpc" in held


def test_go_test_skip_is_exact_and_never_the_items_own_test(tmp_path, aegis_home):
    go = 'package p\n\nimport "crypto/ed25519"\n\nfunc V(k ed25519.PublicKey, m, s []byte) bool { return ed25519.Verify(k, m, s) }\n'
    test = 'package {0}\n\nimport "testing"\n\nfunc {1}(t *testing.T) {{}}\n'
    repo = put(tmp_path / "r", {"go.mod": "module m\n\ngo 1.24\n", "p/p.go": go, "p/p_test.go": test.format("p", "TestMine"),
                                "net/n_test.go": test.format("net", "TestDial")})
    rep = preflight(tmp_path, repo, Fake(), test_skip=["TestDial"])
    assert rep["test_command"] == ["go", "test", "-skip", "^(TestDial)$", "./..."] and verdicts(rep)["p"] == "READY"
    held = verdicts(preflight(tmp_path, repo, Fake(), test_skip=["TestDial", "TestMine"]))["p"]
    assert held.startswith("HOLD") and "--test-skip names TestMine" in held


def test_rust_test_skip_is_exact_and_never_the_items_own_test(tmp_path, aegis_home):
    repo = put(tmp_path / "r", {"Cargo.toml": '[workspace]\nmembers = ["a", "b"]\n', "a/Cargo.toml": crate("a"),
                                "a/src/lib.rs": RS + "#[cfg(test)]\nmod tests { #[test] fn mine() {} }\n",
                                "b/Cargo.toml": crate("b"), "b/src/lib.rs": "",
                                "b/tests/t.rs": "mod hw { #[test] fn needs_tpm() {} }\n"})
    rep = preflight(tmp_path, repo, Fake(), test_skip=["hw::needs_tpm"])
    assert rep["test_command"] == ["cargo", "test", "--quiet", "--target-dir", "target", "--", "--skip", "hw::needs_tpm", "--exact"]
    assert verdicts(rep)["a/src"] == "READY"
    held = verdicts(preflight(tmp_path, repo, Fake(), test_skip=["tests::mine"]))["a/src"]
    assert held.startswith("HOLD") and "--test-skip names tests::mine" in held


def test_the_crates_a_patch_changes_are_checked_against_both_options(tmp_path):
    put(tmp_path, {"Cargo.toml": '[workspace]\nmembers = ["a", "a/in", "b"]\n', "a/Cargo.toml": crate("a-x"), "a/src/lib.rs": "",
                   "a/in/Cargo.toml": crate("a-in"), "a/in/src/lib.rs": "#[test] fn t() {}\n",
                   "b/Cargo.toml": crate("b"), "b/src/net/dial.rs": "#[test] fn dial() {}\n"})
    t = str(tmp_path)
    assert pj.excluded_by(t, ["a/src/lib.rs", "b/src/net/dial.rs"], ["b", "a-in"]) == ["b"]
    assert pj.excluded_by(t, ["a/src/lib.rs"], ["b"]) == [] == pj.excluded_by(t, ["b/src/net/dial.rs"], [])
    assert pj.rust_skipped_in(t, {"b"}, ["net::dial::dial", "gone"]) == ["net::dial::dial"]
    assert pj.rust_skipped_in(t, {"a"}, ["t"]) == []  # a crate inside another one is its own


def test_a_mutant_run_keeps_the_skipped_tests_out(tmp_path):
    put(tmp_path, {"Cargo.toml": '[workspace]\nmembers = ["a"]\n', "a/Cargo.toml": crate("a-x"), "a/src/lib.rs": ""})
    cmd = pj.command(str(tmp_path), pj.Target("Rust"), "docker", ("a",), (), ("hw::t",))
    assert pj.narrow(str(tmp_path), pj.Target("Rust"), cmd, ["a/src/lib.rs"]) == [
        "cargo", "test", "--quiet", "-p", "a-x", "--target-dir", "target", "--", "--skip", "hw::t", "--exact"]


def test_a_go_run_ignores_rust_test_names(tmp_path):
    assert pj.command(str(tmp_path), pj.Target("Go"), "docker", (), (), ("TestDial", "hw::t")) == [
        "go", "test", "-skip", "^(TestDial)$", "./..."]


def test_narrow_keeps_only_the_packages_that_hold_the_paths(tmp_path):
    put(tmp_path, {"m/go.mod": "module m\n", "Cargo.toml": '[workspace]\nmembers = ["a"]\n', "a/Cargo.toml": crate("a-x"), "a/src/lib.rs": ""})
    t = str(tmp_path)
    go = ["go", "test", "-skip", "^(TestDial)$", "./..."]
    assert pj.narrow(t, pj.Target("Go", "m"), go, ["m/p/x.go", "m/p/x_test.go", "m/y.go"]) == [*go[:-1], "./.", "./p"]
    assert pj.narrow(t, pj.Target("Go", "m"), go, ["m/p/x.go", "other/x.go"]) is None
    assert pj.narrow(t, pj.Target("Rust"), ["cargo", "test", "--quiet", "--workspace", "--target-dir", "target"],
                     ["a/src/lib.rs", "a/tests/t.rs"]) == ["cargo", "test", "--quiet", "-p", "a-x", "--target-dir", "target"]
    assert pj.narrow(t, pj.Target("Python"), ["python", "-m", "pytest"], ["a.py"]) is None


@pytest.mark.parametrize("near_passes", [True, False])
def test_near_tests_are_used_only_if_they_pass_on_the_unmutated_code(tmp_path, aegis_home, near_passes):
    put(tmp_path, {"go.mod": "module m\n", "p/x.go": "package p\n"})
    o = Orchestrator(None, Fake(fail={} if near_passes else {"./p": "FAIL"}))
    o.target = pj.Target("Go")
    near = o._near_tests(str(tmp_path), ["go", "test", "./..."], ["p/x.go"])
    assert near == (["go", "test", "./p"] if near_passes else None)
    o.known = frozenset({"t"})
    assert o._near_tests(str(tmp_path), ["go", "test", "./..."], ["p/x.go"]) is None


def test_default_members_are_widened(tmp_path):
    put(tmp_path, {"Cargo.toml": '[workspace]\nmembers = ["a"]\ndefault-members = ["a"]\n' + crate("top", ""), "a/Cargo.toml": crate("a")})
    assert "--workspace" in pj.command(str(tmp_path), pj.Target("Rust"), "docker", [""])


def test_each_project_gets_its_own_tests_and_verdict(tmp_path, aegis_home):
    repo = put(tmp_path / "r", {"go.mod": "module x\n\ngo 1.25\n", "hook/hook.go": GO, "hook/hook_test.go": "package hook\n",
                                "rust/Cargo.toml": crate("api"), "rust/Cargo.lock": "version = 3\n", "rust/src/lib.rs": RS})
    sb = Fake(fail={"cargo": "error: could not compile"})
    rep = preflight(tmp_path, repo, sb)
    v = verdicts(rep)
    assert v["hook"] == "READY" and v["rust/src"].startswith("HOLD - existing tests fail")
    assert rep["test_command"] == ["go", "test", "./..."] and rep["baseline_tests_pass"] is True
    rows = {(p["language"], p["project"]): p for p in rep["projects"]}
    assert rows[("Go", "")]["baseline_tests_pass"] is True and rows[("Rust", "rust")]["baseline_tests_pass"] is False


def test_nested_go_module_uses_its_own_go_mod(tmp_path, aegis_home):
    repo = put(tmp_path / "r", {"go.mod": "module x\n\ngo 1.25\n", "tools/go.mod": "module t\n\ngo 1.25\n",
                                "tools/hook/hook.go": GO})
    sb = Fake()
    rep = preflight(tmp_path, repo, sb)
    assert rep["test_command"] == ["go", "test", "./..."] and sb.dirs == ["tools"]
    assert sb.added[0][0] == ["go", "-C", "tools", "mod", "download"]


def test_item_without_a_manifest_holds(tmp_path, aegis_home):
    repo = put(tmp_path / "r", {"test_x.py": "def test_ok():\n    pass\n", "lib/src/lib.rs": RS})
    (row,) = preflight(tmp_path, repo, Fake())["items"]
    assert row["verdict"].startswith("HOLD - no existing tests found: no readable Cargo.toml") and row["hold_kind"]


def test_excluded_crate_is_its_own_project(tmp_path):
    put(tmp_path, {"Cargo.toml": '[workspace]\nmembers = ["a"]\nexclude = ["fuzz"]\n', "a/Cargo.toml": crate("a"),
                   "fuzz/Cargo.toml": crate("fuzz")})
    assert pj.target_of(str(tmp_path), "Rust", "fuzz/src") == pj.Target("Rust", "fuzz")
    assert pj.target_of(str(tmp_path), "Rust", "a/src") == pj.Target("Rust", "")


# -- images follow the project, never an operator's choice
def test_image_follows_the_target_unless_the_operator_chose_one(tmp_path, monkeypatch):
    monkeypatch.delenv("AEGIS_SANDBOX_IMAGE", raising=False)
    monkeypatch.setattr(si, "image_present", lambda tag: tag == si.rust_tag("1.93.0", True))
    put(tmp_path, {"rust/Cargo.toml": crate("a"), "test_x.py": ""})
    t = pj.Target("Rust", "rust")
    auto = Orchestrator(None, SandboxRunner(backend="docker", image=si.image_for(str(tmp_path))))
    assert auto._sandbox_for(str(tmp_path), t).image == si.RUST_LOCAL_TAG
    (tmp_path / "rust" / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "1.93.0"\n')
    assert auto._sandbox_for(str(tmp_path), t).image == si.rust_tag("1.93.0", True)
    mine = SandboxRunner(backend="docker", image="mine:1")
    assert Orchestrator(None, mine)._sandbox_for(str(tmp_path), t) is mine


# -- missing submodules
def test_dangling_link_does_not_stop_the_run_and_the_submodule_is_named(tmp_path, aegis_home):
    repo = put(tmp_path / "r", {"go.mod": "module x\n\ngo 1.25\n", "hook/hook.go": GO, "real.txt": "hi",
                                ".gitmodules": '[submodule "dep"]\n\tpath = third_party/dep\n\turl = https://example.com/d\n'})
    (repo / "third_party" / "dep").mkdir(parents=True)
    os.symlink("third_party/dep/src", repo / "linked")
    os.symlink("real.txt", repo / "fine.txt")
    rep = preflight(tmp_path, repo, Fake())
    assert verdicts(rep)["hook"] == "READY" and rep["skipped_links"] == ["linked"]
    (row,) = preflight(tmp_path, repo, Fake(fail={"go": "cannot find module"}))["items"]
    assert "git submodules not checked out: third_party/dep" in row["verdict"]


def test_copy_keeps_links_that_resolve(tmp_path, monkeypatch):
    import shutil
    from aegis.remediate.treeutil import _copy_ignore
    repo = put(tmp_path / "r", {"a/real.txt": "hi"})
    os.symlink("real.txt", repo / "a" / "fine.txt")
    os.symlink("gone.txt", repo / "a" / "dead.txt")
    monkeypatch.chdir(tmp_path)  # a relative link resolves from its own directory, not from here
    shutil.copytree(repo, tmp_path / "out", ignore=_copy_ignore(str(repo), dangling=True))
    assert sorted(os.listdir(tmp_path / "out" / "a")) == ["fine.txt", "real.txt"]


# -- git dependencies
GIT = 'version = 3\n\n[[package]]\nname = "x"\nversion = "1.0.0"\nsource = "git+https://github.com/o/x?rev=aa#%s"\n'


def test_git_dependency_needs_the_operators_host_and_a_locked_commit(tmp_path, aegis_home):
    repo = put(tmp_path / "r", {"Cargo.toml": crate("a", 'ed25519-dalek = "2"\nx = { git = "https://github.com/o/x", rev = "aa" }\n'),
                                "Cargo.lock": GIT % ("a" * 40), "src/lib.rs": RS})
    (row,) = preflight(tmp_path, repo, Fake())["items"]
    assert "--allow-git-host github.com" in row["verdict"] and row["verdict"].startswith("HOLD")
    sb = Fake()
    (row,) = preflight(tmp_path, repo, sb, git_hosts=("github.com",))["items"]
    assert row["verdict"] == "READY" and "github.com" in sb.added[0][1]
    (repo / "Cargo.lock").write_text(GIT % "main")
    (row,) = preflight(tmp_path, repo, Fake(), git_hosts=("github.com",))["items"]
    assert "not locked to a full commit id" in row["verdict"]


# -- target paths inside the repository
def test_target_path_may_leave_its_crate_but_not_the_repository(tmp_path):
    repo = put(tmp_path / "r", {"Cargo.toml": '[workspace]\nmembers = ["b"]\n',
                                "b/Cargo.toml": crate("b", "") + '[[bench]]\nname = "z"\npath = "../a/benches/z.rs"\n'})
    (tmp_path / "s").mkdir()
    depres._stage_cargo(str(repo), str(tmp_path / "s"))
    assert (tmp_path / "s" / "a" / "benches" / "z.rs").read_text() == ""
    (repo / "b" / "Cargo.toml").write_text(crate("b", "") + '[[bench]]\nname = "z"\npath = "../../z.rs"\n')
    (tmp_path / "s2").mkdir()
    with pytest.raises(depres.ManifestError, match="relative and inside the repository"):
        depres._stage_cargo(str(repo), str(tmp_path / "s2"))


# -- dependencies are added to the crate that needs them
class Adder(Fake):
    def add_dependencies(self, staging, argv, hosts, env):
        self.added.append((list(argv), sorted(str(p.relative_to(staging)) for p in Path(staging).rglob("*") if p.is_file())))
        p = Path(staging, "rust/api/Cargo.toml") if argv[0] == "cargo" else Path(staging, "tools/go.mod")
        p.write_text(p.read_text() + ("ml-dsa = \"0.1\"\n" if argv[0] == "cargo" else "require example.com/m v1.0.0\n"))
        return SandboxResult(0, "", "", False, True, "docker")


def test_dependency_is_added_to_the_member_crate_and_the_workspace_lockfile(tmp_path):
    put(tmp_path, {"rust/Cargo.toml": '[workspace]\nmembers = ["api"]\n', "rust/Cargo.lock": "version = 3\n",
                   "rust/api/Cargo.toml": crate("api"), "rust/api/src/lib.rs": RS})
    sb = Adder()
    c = depres.add_dependencies("Rust", str(tmp_path), [{"name": "ml-dsa", "version": "0.1"}], sb, ("ml-dsa",),
                                project="rust", package="rust/api")
    assert list(c.files) == ["rust/api/Cargo.toml"]
    argv, staged = sb.added[0]
    assert argv == ["cargo", "add", "--quiet", "--manifest-path", "rust/api/Cargo.toml", "--", "ml-dsa@0.1"]
    assert staged == ["rust/Cargo.lock", "rust/Cargo.toml", "rust/api/Cargo.toml", "rust/api/src/lib.rs"]


def test_go_dependency_is_added_to_the_nested_module(tmp_path):
    put(tmp_path, {"tools/go.mod": "module t\n\ngo 1.25\n"})
    sb = Adder()
    c = depres.add_dependencies("Go", str(tmp_path), [{"name": "example.com/m", "version": "v1.0.0"}], sb,
                                ("example.com/m",), project="tools")
    assert list(c.files) == ["tools/go.mod"] and sb.added[0][0][:4] == ["go", "-C", "tools", "get"]


# -- sandbox space
def test_full_sandbox_disk_names_the_option(tmp_path, aegis_home):
    repo = put(tmp_path / "r", {"go.mod": "module x\n\ngo 1.25\n", "hook/hook.go": GO})
    (row,) = preflight(tmp_path, repo, Fake(fail={"go": "compile: write $WORK/b1: no space left on device"}))["items"]
    assert "--sandbox-tmp" in row["verdict"] and "--sandbox-memory" in row["verdict"]


def test_a_missing_pinned_toolchain_names_the_image_to_build(tmp_path, aegis_home):
    repo = put(tmp_path / "r", {"Cargo.toml": crate("a"), "src/lib.rs": RS,
                                "rust-toolchain.toml": '[toolchain]\nchannel = "1.93.0"\n'})
    sb = Fake()
    sb.run = lambda *a, **k: SandboxResult(1, "", "info: syncing channel updates for 1.93.0-aarch64\n", False, True, "docker")
    (row,) = preflight(tmp_path, repo, sb)["items"]
    assert "aegis sandbox build --rust --toolchain 1.93.0" in row["verdict"]


def test_sandbox_limit_options(tmp_path):
    import argparse
    from aegis import cli
    ap = argparse.ArgumentParser()
    cli._provider_args(ap)
    assert cli._limits(ap.parse_args([])) == SandboxLimits()
    lim = cli._limits(ap.parse_args(["--sandbox-tmp", "4g", "--sandbox-memory", "8g", "--sandbox-timeout", "1200"]))
    assert (lim.tmp_size, lim.memory, lim.timeout_s) == ("4g", "8g", 1200)
    for bad in (["--sandbox-tmp", "4g,exec"], ["--sandbox-memory", "0g"], ["--sandbox-timeout", "0"]):
        with pytest.raises(SystemExit):
            ap.parse_args(bad)


# -- the TLS step groups crates the same way
def _tls_projects(root):
    from aegis.remediate.tls_step import _projects
    return {p: (m, bool(why)) for p, m, why in _projects(str(root))}


def test_tls_step_keeps_members_in_their_own_workspace(tmp_path):
    put(tmp_path, {"programs/p/Cargo.toml": crate("p", 'sdk = { path = "../../rust/sdk" }\n'),
                   "rust/Cargo.toml": '[workspace]\nmembers = ["api", "sdk"]\n', "rust/Cargo.lock": "version = 3\n",
                   "rust/api/Cargo.toml": crate("api"), "rust/sdk/Cargo.toml": crate("sdk")})
    got = _tls_projects(tmp_path)
    assert got["programs/p"] == (["programs/p"], False)
    assert set(got) == {"programs/p", "rust"} and {"rust/api", "rust/sdk"} <= set(got["rust"][0])


def test_tls_step_does_not_plan_members_of_an_unreadable_workspace(tmp_path):
    put(tmp_path, {"rust/Cargo.toml": '[workspace]\nmembers = ["api"]\n',
                   "rust/api/Cargo.toml": crate("api", 'x = { path = "../../../out" }\n')})
    assert _tls_projects(tmp_path) == {"rust": ([], True)}


def test_copy_tree_keeps_content_mode_and_times_and_the_copies_are_independent(tmp_path):
    from aegis.remediate.treeutil import copy_tree
    put(tmp_path / "a", {"x/run.sh": "one", "y.txt": "two"})
    os.chmod(tmp_path / "a/x/run.sh", 0o755)
    os.utime(tmp_path / "a/x/run.sh", (1_000_000_000, 1_000_000_000))
    (tmp_path / "a/link").symlink_to("y.txt")
    copy_tree(str(tmp_path / "a"), str(tmp_path / "b"))
    got = (tmp_path / "b/x/run.sh").stat()
    assert got.st_mode & 0o777 == 0o755 and int(got.st_mtime) == 1_000_000_000
    assert (tmp_path / "b/link").read_text() == "two" and not (tmp_path / "b/link").is_symlink()
    (tmp_path / "b/y.txt").write_text("changed")
    assert (tmp_path / "a/y.txt").read_text() == "two"
