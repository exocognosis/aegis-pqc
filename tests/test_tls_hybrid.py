"""aegis tls-hybrid: the Rust TLS templates, the ClientHello gate and the already-hybrid result (no Docker, no network)."""
import json
import re
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

from aegis import runrecord, scope, tls_template as tpl
from aegis.findings import is_confirmed
from aegis.remediate import tls_run, tls_rust, workitems
from aegis.remediate.treeutil import tree_files, tree_sha3
from aegis.sandbox import SandboxResult
from aegis.scanner import scan_path

LOCK = """version = 4

[[package]]
name = "ws"
version = "0.1.0"
dependencies = ["rustls 0.23.43", "tokio-tungstenite {ws}"]

[[package]]
name = "rustls"
version = "0.21.12"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "rustls"
version = "0.23.43"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "tokio-tungstenite"
version = "{ws}"
source = "registry+https://github.com/rust-lang/crates.io-index"
"""
CLIENT = """\
//! A client.

use std::fmt;

use tokio_tungstenite::{connect_async, tungstenite::Message};
use url::Url;

pub mod wire;

/// Connects with `connect_async`.
pub async fn open(url: Url) -> bool {
    connect_async(url).await.is_ok()
}

#[cfg(test)]
mod tests {
    use tokio_tungstenite::connect_async_with_config;
}
"""
WS_DEPS = '''[dependencies]
# transport
tokio-tungstenite = { version = "0.20", features = ["native-tls"] }
tokio = { version = "1", features = ["full"] }
url = "2"
'''


def _repo(root: Path, deps=WS_DEPS, lib=CLIENT, ws="0.20.1", more=()):
    (root / "src").mkdir(parents=True)
    (root / "Cargo.toml").write_text('[package]\nname = "ws"\nversion = "0.1.0"\nedition = "2021"\n\n' + deps)
    (root / "Cargo.lock").write_text(LOCK.replace("{ws}", ws))
    (root / "src/lib.rs").write_text(lib)
    (root / "src/wire.rs").write_text("")
    for rel, text in dict(more).items():
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text)
    return str(root)


def _crate(repo, project=""):
    return tls_rust.find_crate(repo, project, "ws")


# ------------------------------------------------------------------ websocket template

def test_websocket_template_reroutes_the_import_and_adds_the_helper(tmp_path):
    repo = _repo(tmp_path / "r")
    e = tls_rust.websocket(repo, _crate(repo), "0.24.0")
    lib = e.files["src/lib.rs"]
    assert "use tokio_tungstenite::tungstenite::Message;\nuse url::Url;\n\nuse crate::hybrid_tls::connect_async;\n" in lib
    assert "pub mod wire;\n\nmod hybrid_tls;\n" in lib
    assert "use tokio_tungstenite::connect_async_with_config;" in lib  # test code is left alone
    assert "/// Connects with `connect_async`." in lib and e.files["src/hybrid_tls.rs"] == tpl.HELPER
    deps = tomllib.loads(e.files["Cargo.toml"])["dependencies"]
    assert deps["tokio-tungstenite"] == {"version": "0.24.0", "features": ["rustls-tls-native-roots", "url"]}
    assert "prefer-post-quantum" not in deps["rustls"]["features"]  # the helper alone decides the order
    assert "# transport\n" in e.files["Cargo.toml"]
    assert max(len(x) for x in e.files["Cargo.toml"].splitlines()) <= 80


def test_websocket_mutants_cover_the_helper_and_every_call_site(tmp_path):
    repo = _repo(tmp_path / "r", lib=CLIENT + "\npub async fn two() {\n    let _ = tokio_tungstenite::connect_async(\"wss://x\").await;\n}\n",
                 more={"src/wire.rs": "use tokio_tungstenite::connect_async;\npub async fn w() { let _ = connect_async(\"ws://x\").await; }\n"})
    e = tls_rust.websocket(repo, _crate(repo), "0.24.0")
    reverted = [m for m in e.mutants if m.operator == "call-site-reverted"]
    assert sorted((m.path) for m in reverted) == ["src/lib.rs", "src/lib.rs", "src/wire.rs"]
    assert len({m.source for m in e.mutants}) == len(e.mutants) == len(tpl.HELPER_MUTANTS) + 3
    for m in e.mutants:
        assert m.source != e.files[m.path]
        if m.path == "src/lib.rs":
            assert m.source.count("mod hybrid_tls;") == 1


@pytest.mark.parametrize("change, msg", [
    ({"lib": CLIENT.replace("{connect_async, tungstenite::Message}", "{connect_async as c, tungstenite::Message}").replace(" connect_async(url)", " c(url)")}, "import of connect_async"),
    ({"lib": CLIENT.replace("connect_async(url)", "tokio_tungstenite::client_async_tls(url, 1)")}, "client_async_tls"),
    ({"lib": "pub use tokio_tungstenite::connect_async;\n"}, "re-exported"),
    ({"lib": "use tokio_tungstenite as t;\npub async fn f() { let _ = t::connect_async(\"x\").await; }\n"}, "t::connect_async"),
    ({"lib": "pub fn nothing() {}\n"}, "no `tokio_tungstenite::connect_async` call"),
    ({"lib": "mod hybrid_tls {}\n" + CLIENT}, "hybrid_tls module"),
    ({"deps": WS_DEPS.replace("native-tls", "rustls-tls-webpki-roots")}, "rustls-tls-webpki-roots"),
    ({"deps": WS_DEPS + 'rustls = "0.23"\n'}, "already depends on rustls"),
    ({"deps": WS_DEPS.replace('features = ["native-tls"]', 'features = ["connect"]')}, "TLS features none"),
    ({"deps": WS_DEPS.replace("[dependencies]\n# transport\ntokio-tungstenite = { version = \"0.20\", features = [\"native-tls\"] }",
                              "[dependencies.tokio-tungstenite]\nversion = \"0.20\"\nfeatures = [\"native-tls\"]\n\n[dependencies]")}, "no plain"),
    ({"more": {"src/hybrid_tls.rs": ""}}, "already exists"),
    ({"more": {"src/wire.rs": "use super::*;\npub async fn w() { let _ = connect_async(\"x\").await; }\n"}}, "without an explicit"),
    ({"more": {"src/bin/x.rs": "use tokio_tungstenite::connect_async;\nfn main() { let _ = connect_async(\"x\"); }\n"}}, "binary next to a library"),
])
def test_websocket_template_holds_on_anything_it_does_not_recognise(tmp_path, change, msg):
    repo = _repo(tmp_path / "r", **change)
    with pytest.raises(tls_rust.TlsHold, match=re.escape(msg)):
        tls_rust.websocket(repo, _crate(repo), "0.24.0")


def test_version_order_prefers_what_is_locked(tmp_path):
    repo = _repo(tmp_path / "a")
    assert tls_rust.websocket_versions(repo, _crate(repo)) == ["0.24.0"]
    extra = "".join(f'\n[[package]]\nname = "tokio-tungstenite"\nversion = "{v}"\n' for v in ("0.26.2", "0.28.0"))
    (tmp_path / "a/Cargo.lock").write_text(LOCK.replace("{ws}", "0.20.1") + extra)
    assert tls_rust.websocket_versions(repo, _crate(repo)) == ["0.28.0", "0.26.2", "0.24.0"]
    new = _repo(tmp_path / "b", deps=WS_DEPS.replace("0.20", "0.26"), ws="0.26.2")
    assert tls_rust.websocket_versions(new, _crate(new)) == ["0.26.2"]
    kept = tomllib.loads(tls_rust.websocket(new, _crate(new), "0.26.2").files["Cargo.toml"])["dependencies"]
    assert kept["tokio-tungstenite"] == {"version": "0.26", "features": ["rustls-tls-native-roots"]}


# ------------------------------------------------------------------ prefer template

PREFER = '[dependencies]\nrustls = { version = "0.23.36", default-features = false, features = ["aws_lc_rs", "std", "tls12"] }\n'
PREFER_LIB = "pub fn init() {\n    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();\n}\n"
FEATURES = '[features]\ndefault = ["aws_lc_rs", "prefer-post-quantum"]\nprefer-post-quantum = ["aws_lc_rs"]\naws_lc_rs = []\nring = []\n'


def _vendor(tmp_path, features=FEATURES):
    d = tmp_path / "vendor/rustls-0.23.43"
    d.mkdir(parents=True)
    (d / "Cargo.toml").write_text(features)
    return str(tmp_path / "vendor")


def test_prefer_template_adds_one_feature(tmp_path):
    repo = _repo(tmp_path / "r", deps=PREFER, lib=PREFER_LIB)
    c = _crate(repo)
    e = tls_rust.prefer(repo, c, _vendor(tmp_path))
    assert '"tls12", "prefer-post-quantum"] }' in e.files["Cargo.toml"] and len(e.files) == 1
    (m,) = e.mutants
    assert m.source == (tmp_path / "r/Cargo.toml").read_text() and m.line == 7
    assert tls_rust.default_driver(repo, c) == tpl.DEFAULT_PROVIDER_DRIVER and tls_rust.pick(repo, c) == tls_rust.PREFER


def test_prefer_template_edits_the_workspace_entry_over_several_lines(tmp_path):
    repo = tmp_path / "r"
    _repo(repo / "rust/base", deps="[dependencies]\nrustls.workspace = true\n", lib=PREFER_LIB)
    (repo / "rust/Cargo.toml").write_text('[workspace]\nmembers = ["base"]\n\n[workspace.dependencies]\n'
                                          'rustls = { version = "0.23", default-features = false, features = [\n'
                                          '  "aws_lc_rs",\n  "std",\n] }\nserde = "1"\n')
    (repo / "rust/base/Cargo.lock").rename(repo / "rust/Cargo.lock")
    e = tls_rust.prefer(str(repo), _crate(str(repo), "rust"), _vendor(tmp_path))
    assert '  "std",\n  "prefer-post-quantum",\n] }\nserde = "1"\n' in e.files["rust/Cargo.toml"] and "shared" in e.note


@pytest.mark.parametrize("deps, features, msg", [
    (PREFER.replace("aws_lc_rs", "ring"), FEATURES, "without aws-lc-rs"),
    (PREFER, FEATURES.replace("prefer-post-quantum", "x"), "newer rustls"),
    ('[dependencies]\nrustls = "0.23"\n', FEATURES, "already enabled"),
    (PREFER.replace("[dependencies]", "[dev-dependencies]"), FEATURES, "does not depend on rustls"),
])
def test_prefer_template_holds(tmp_path, deps, features, msg):
    repo = _repo(tmp_path / "r", deps=deps, lib=PREFER_LIB)
    with pytest.raises(tls_rust.TlsHold, match=msg):
        tls_rust.prefer(repo, _crate(repo), _vendor(tmp_path, features))


def test_no_default_driver_for_custom_groups(tmp_path):
    repo = _repo(tmp_path / "r", deps=PREFER, lib=PREFER_LIB + "pub fn g(p: &mut P) { p.kx_groups.clear(); }\n")
    assert tls_rust.default_driver(repo, _crate(repo)) is None


def test_helper_mutants_each_change_the_helper_once():
    for op, text, swap, _what in tpl.HELPER_MUTANTS:
        assert tpl.HELPER.count(text) == 1 and text != swap, op


# ------------------------------------------------------------------ the run

HYBRID, CLASSICAL = [4588, 29], [29]


class Cargo:
    """Answers `cargo test` from the tree: which groups the code on disk would send."""
    backend = "docker"

    def __init__(self, groups, tests_pass=lambda tree: True, compiles=lambda tree: True, bare=lambda tree: True):
        self.bare = bare
        self.groups, self.tests_pass, self.compiles, self.calls = groups, tests_pass, compiles, []

    def image_id(self):
        return "sha256:test"

    def build_volume(self):
        import contextlib
        return contextlib.nullcontext("vol")

    def add_dependencies(self, staging, argv, hosts, env):
        d = Path(staging) / "vendor/rustls-0.23.43"
        d.mkdir(parents=True)
        (d / "Cargo.toml").write_text(FEATURES)
        return SandboxResult(0, "", "", False, True, "docker")

    def run(self, tree, cmd, deps=None, workdir="", extra_env=None, build_volume=None):
        if cmd[-1].endswith("version"):
            return SandboxResult(0, "tool 1.0", "", False, True, "docker")
        self.calls.append((cmd, extra_env))
        out = lambda rc, o="", e="": SandboxResult(rc, o, e, False, True, "docker")  # noqa: E731
        if cmd[0] == "rustfmt":
            return out(0)
        if not self.compiles(Path(tree)):
            return out(101, "", "error[E0308]: mismatched types\n  --> src/lib.rs:9:5\n\nerror: could not compile `ws`")
        if "--no-default-features" in cmd:
            return out(0 if self.bare(Path(tree)) else 101)
        if "--test" not in cmd:
            return out(0 if self.tests_pass(Path(tree)) else 101, "test result")
        g = self.groups(Path(tree))
        if g is None:
            return out(101, "parser_reads_a_classical_client_hello ... ok", "the crate opened no connection")
        return out(0 if g == HYBRID else 101, f"aegis-kx key_share={g} supported_groups={g}\n"
                   "parser_reads_a_classical_client_hello ... ok")


def _feature_groups(tree):
    return HYBRID if "prefer-post-quantum" in (tree / "Cargo.toml").read_text() else CLASSICAL


def _go(tmp_path, cargo, repo=None, **kw):
    repo = repo or _repo(tmp_path / "r", deps=PREFER + 'ed25519-dalek = "2"\n', lib=PREFER_LIB)  # an unconfirmed finding beside it
    rec = tls_run.TlsRun(cargo).run(repo, str(tmp_path / "out"), "ws", **kw)
    return rec, rec["items"][0], tmp_path / "out"


def test_run_ships_only_with_a_classical_original_and_a_killed_mutant(tmp_path):
    rec, it, out = _go(tmp_path, Cargo(_feature_groups))
    assert [t["state"] for t in it["transitions"]] == [
        "DEPENDENCIES", "BASELINE_TESTS_PASS", "ORIGINAL_CLASSICAL", "PATCH_APPLIED", "TESTS_PASS", "DIFF_TESTS_PASS",
        "MUTANTS_KILLED", it["transitions"][-1]["state"]]
    g = it["gate"]
    assert g["passed"] and g["killed"] == g["total_mutants"] == 1
    assert g["handshake"]["original"]["key_share"] == CLASSICAL and g["handshake"]["patched"]["key_share"] == HYBRID
    assert it["bundle"]["mutation_gate"] == g and it["bundle"]["eligibility"]["scope"]["id"] == "aegis-rust-tls"
    assert it["verdict"] == "SHIP" and it["bundle"]["bundle_version"] == "1.2"  # the format published verifiers read
    patch = (out / "change.patch").read_text()
    assert '+rustls = { version = "0.23.36"' in patch and "+++ b/tests/aegis_hybrid_kx.rs" in patch
    att = json.loads((out / "attestation.json").read_text())
    assert [(x["algorithm"], x["standard"]) for x in att["plan"]["steps"]] == [
        ("TLS stack reference", "ML-KEM-768 (FIPS 203)")]
    assert [x["provider"] for x in att["inference"]] == ["rule:RS-TLS-PREFER-001", "rule:default-driver"]
    standalone = subprocess.run([sys.executable, "-I", "tools/aegis-verify.py", "bundle", str(out / "attestation.json"),
                                 "--trust", rec["signature"]["key_id"]], capture_output=True, text=True)
    assert standalone.returncode == 0 and "VERIFIED" in standalone.stdout, standalone.stdout + standalone.stderr
    assert set(it["toolchain"]) == {"version", "image_id"} and g["handshake"]["driver"].startswith("aegis: rustls default")
    assert rec["model"] is None and rec["kind"] == runrecord.KIND
    assert all(c.index("--config") < c.index(" test ") for c in it["commands"])  # else cargo drops the offline sources


@pytest.mark.parametrize("groups, msg", [
    (lambda t: None, "no ClientHello from the original"),
    (lambda t: CLASSICAL, "patched ClientHello is not hybrid"),
])
def test_run_holds_when_the_wire_says_so(tmp_path, groups, msg):
    _rec, it, out = _go(tmp_path, Cargo(groups))
    assert it["verdict"].startswith("HOLD") and msg in it["verdict"] and "bundle" not in it
    assert not (out / "change.patch").exists()
    assert (out / "tree/Cargo.toml").read_text() == (tmp_path / "r/Cargo.toml").read_text()
    assert not (out / "tree/tests/aegis_hybrid_kx.rs").exists()


def test_already_hybrid_is_evidence_and_never_a_ship(tmp_path):
    _rec, it, out = _go(tmp_path, Cargo(lambda t: HYBRID))
    assert it["verdict"].startswith("ALREADY-HYBRID") and "bundle" not in it and not (out / "change.patch").exists()


def test_baseline_failure_holds_before_any_change(tmp_path):
    _rec, it, _out = _go(tmp_path, Cargo(_feature_groups, tests_pass=lambda t: False))
    assert "before any change" in it["verdict"]


WS_DRIVER = "fn drive(port: u16) {\n    let _ = port;\n}\n"


def _ws_groups(helper_only):
    def groups(tree):
        h = tree / "src/hybrid_tls.rs"
        if not h.exists():
            return CLASSICAL
        text, lib = h.read_text(), (tree / "src/lib.rs").read_text()
        if not helper_only and "crate::hybrid_tls::connect_async" not in lib:
            return CLASSICAL
        return HYBRID if text == tpl.HELPER else CLASSICAL
    return groups


def test_websocket_run_kills_the_reverted_call_site(tmp_path):
    repo = _repo(tmp_path / "r")
    _rec, it, _out = _go(tmp_path, Cargo(_ws_groups(False)), repo, driver=WS_DRIVER)
    assert it["gate"]["killed"] == len(tpl.HELPER_MUTANTS) + 1, it["verdict"]
    assert it["bundle"]["inference_leaf_count"] == 2


def test_files_a_build_script_rewrites_stay_out_of_the_signed_head(tmp_path):
    repo = _repo(tmp_path / "r", deps=PREFER, lib=PREFER_LIB)

    def build(tree):
        (tree / "src/wire.rs").write_text("// generated\n")
        return True
    _rec, it, out = _go(tmp_path, Cargo(_feature_groups, tests_pass=build), repo)
    assert it["verdict"] == "SHIP" and it["rewritten_by_build"] == ["src/wire.rs"]
    applied = tmp_path / "clean"
    shutil.copytree(repo, applied)
    subprocess.run(["git", "apply", str(out / "change.patch")], cwd=applied, check=True)
    assert tree_sha3(str(applied), tree_files(str(applied))) == it["bundle"]["subject"]["head"]["tree_sha3"]


@pytest.mark.parametrize("broken", [False, True])
def test_the_compiler_version_is_recorded_or_the_run_holds(tmp_path, broken):
    class Rustup(Cargo):
        def run(self, tree, cmd, *a, extra_env=None, **k):
            if cmd == ["rustc", "--version"]:  # rustup's wrapper fails when its cargo home is read-only
                if broken or not (extra_env or {}).get("CARGO_HOME", "").startswith("/tmp/"):
                    return SandboxResult(1, "", "error: could not remove 'setup' file", False, True, "docker")
                return SandboxResult(0, "rustc 1.90.0\n", "", False, True, "docker")
            return super().run(tree, cmd, *a, extra_env=extra_env, **k)
    _rec, it, _out = _go(tmp_path, Rustup(_feature_groups), _repo(tmp_path / "r", deps=PREFER, lib=PREFER_LIB))
    if broken:
        assert it["verdict"].startswith("HOLD - `rustc --version` gave no version") and "setup" in it["verdict"]
    else:
        assert it["verdict"] == "SHIP" and it["toolchain"]["version"] == "rustc 1.90.0"


def test_a_driver_that_misses_the_call_site_holds(tmp_path):
    repo = _repo(tmp_path / "r")
    _rec, it, _out = _go(tmp_path, Cargo(_ws_groups(True)), repo, driver=WS_DRIVER)
    assert "mutant survived" in it["verdict"] and "src/lib.rs" in it["verdict"]


def test_a_mutant_that_does_not_build_is_not_a_kill(tmp_path):
    repo = _repo(tmp_path / "r")
    ok = lambda t: not (t / "src/hybrid_tls.rs").exists() or "SECP256R1" in (t / "src/hybrid_tls.rs").read_text()  # noqa: E731
    _rec, it, _out = _go(tmp_path, Cargo(_ws_groups(False), compiles=ok), repo, driver=WS_DRIVER)
    assert "could not be judged (build-failed)" in it["verdict"]


def test_version_that_does_not_compile_is_rolled_back_and_the_next_one_tried(tmp_path):
    repo = _repo(tmp_path / "r")
    lock = tmp_path / "r/Cargo.lock"
    lock.write_text(lock.read_text() + '\n[[package]]\nname = "tokio-tungstenite"\nversion = "0.28.0"\n')
    ok = lambda t: '"0.28.0"' not in (t / "Cargo.toml").read_text()  # noqa: E731
    _rec, it, _out = _go(tmp_path, Cargo(_ws_groups(False), compiles=ok), repo, driver=WS_DRIVER)
    assert it["dependency_change"]["tried"] == [{"version": "0.28.0", "result": "does not compile: error[E0308]: mismatched types (src/lib.rs:9:5)"}]
    assert it["dependency_change"]["tokio-tungstenite"] == "0.24.0" and it["gate"]["passed"]


@pytest.mark.parametrize("bare, ok", [
    (lambda t: True, True),                                      # still builds without the dependency
    (lambda t: False, True),                                     # never did
    (lambda t: not (t / "src/hybrid_tls.rs").exists(), False),   # the patch broke it
])
def test_an_optional_dependency_must_stay_optional(tmp_path, bare, ok):
    repo = _repo(tmp_path / "r", deps=WS_DEPS.replace('["native-tls"] }', '["native-tls"], optional = true }')
                 + "\n[features]\ndefault = [\"tokio-tungstenite\"]\n")
    _rec, it, _out = _go(tmp_path, Cargo(_ws_groups(False), bare=bare), repo, driver=WS_DRIVER)
    assert it["verdict"] == "SHIP" if ok else "no longer builds without it" in it["verdict"]


@pytest.mark.parametrize("driver, msg", [(None, "a driver is needed"), ("fn other() {}", "must define"),
                                         ('fn drive(port: u16) { std::fs::read("x"); }', "not read its source")])
def test_driver_rules(tmp_path, driver, msg):
    _rec, it, _out = _go(tmp_path, Cargo(_feature_groups), _repo(tmp_path / "r"), driver=driver)
    assert msg in it["verdict"]


def test_reasons_come_before_the_driver_question(tmp_path):
    odd = _repo(tmp_path / "r", lib="use native_tls::TlsConnector;\n" + CLIENT)
    assert "`native_tls` is not a call shape" in _go(tmp_path, Cargo(_feature_groups), odd)[1]["verdict"]
    (tmp_path / "r/src/lib.rs").rename(tmp_path / "r/src/main.rs")
    assert "no library target" in _go(tmp_path, Cargo(_feature_groups), odd)[1]["verdict"]


# ------------------------------------------------------------------ Go

GO_TEST = "package p\n\nimport \"testing\"\n\nfunc TestHybrid(t *testing.T) {}\n"


class Go(Cargo):
    def __init__(self, on=True, off=False):
        self.on, self.off, self.calls = on, off, []

    def add_dependencies(self, staging, argv, hosts, env):
        return SandboxResult(0, "", "", False, True, "docker")

    def run(self, tree, cmd, deps=None, workdir="", extra_env=None, build_volume=None):
        if cmd[-1] == "version":
            return SandboxResult(0, "go version go1.27 linux/arm64", "", False, True, "docker")
        self.calls.append((cmd, extra_env))
        if "-run" not in cmd:
            return SandboxResult(0, "ok", "", False, True, "docker")
        ok = self.off if "GODEBUG" in extra_env else self.on
        return SandboxResult(0 if ok else 1, f"--- {'PASS' if ok else 'FAIL'}: TestHybrid", "", False, True, "docker")


@pytest.mark.parametrize("on, off, start", [(True, False, "ALREADY-HYBRID"), (True, True, "HOLD - control failed"),
                                            (False, False, "HOLD - the test does not see")])
def test_go_check_needs_the_switched_off_control(tmp_path, on, off, start):
    (tmp_path / "r/node/p").mkdir(parents=True)
    (tmp_path / "r/node/go.mod").write_text("module example.com/node\n\ngo 1.26\n")
    (tmp_path / "r/node/p/p.go").write_text("package p\n")
    go = Go(on, off)
    rec = tls_run.TlsRun(go).verify_go(str(tmp_path / "r"), str(tmp_path / "o"), "./p", GO_TEST, "hybrid_test.go", "node")
    assert rec["items"][0]["verdict"].startswith(start)
    assert "scope" not in rec and runrecord.verify(rec, [rec["signature"]["key_id"]])[0]
    assert "tlsmlkem=0" in [e.get("GODEBUG") for _c, e in go.calls] and all(e["CGO_ENABLED"] == "1" for _c, e in go.calls)


# ------------------------------------------------------------------ policy, scope and scanner


def test_tls_policy_stays_out_of_the_model_pipeline(tmp_path):
    assert workitems.TLS_POLICY not in workitems.POLICIES
    repo = _repo(tmp_path / "r", deps=PREFER, lib=PREFER_LIB)
    items, unplanned = workitems.plan(scan_path(repo))
    assert not items and any("not code" in u["reason"] for u in unplanned)


def test_existing_policy_definitions_gain_no_key():
    for p in workitems.POLICIES:
        for lang in p.languages:
            d = workitems.policy_definition(p, lang)
            assert d["allowed_dependencies"] == list(workitems.ALLOWED_DEPS[lang]) and "dependencies" not in d


def test_tls_scope_names_its_own_dependencies():
    s = scope.load(scope.RUST_TLS_SCOPE)
    assert scope.load().id == "aegis-pilot" and s.id == "aegis-rust-tls"
    d = workitems.policy_definition(workitems.TLS_POLICY, "Rust")
    assert d["allowed_dependencies"] == ["rustls", "rustls-native-certs", "tokio-tungstenite"]


def test_scanner_reads_what_rustls_offers(tmp_path):
    repo = _repo(tmp_path / "r", deps=PREFER, lib="")
    (f,) = [f for f in scan_path(repo)["findings"] if f["file"] == "Cargo.toml"]
    assert f["evidence"] == ["manifest_tls_feature"] and is_confirmed(f)
    hybrid = _repo(tmp_path / "h", deps=PREFER.replace('"tls12"', '"tls12", "prefer-post-quantum"'), lib="")
    (f,) = [f for f in scan_path(hybrid)["findings"] if f["file"] == "Cargo.toml"]
    assert "already_hybrid" in f["context_flags"] and not is_confirmed(f)
