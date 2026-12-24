"""Go and Rust patch-derived mutants (tree-sitter backend) and their mutation gate."""
import difflib
import re
import json
import os
import shutil
from pathlib import Path

import pytest

pytest.importorskip("tree_sitter")
pytest.importorskip("tree_sitter_go")
pytest.importorskip("tree_sitter_rust")

from aegis import scope as scopes
from aegis.go_template import HYBRID_GO, HYBRID_GO_CIRCL
from aegis.remediate import mutants as mutgen
from aegis.remediate import mutants_ts
from aegis.remediate import patch as patcher
from aegis.rs_template import HYBRID_RS, HYBRID_RS_AWSLC

FIX = os.path.join(os.path.dirname(__file__), "fixtures", "remediation")
ALL = set(range(1, 1000))
needs_go = pytest.mark.skipif(shutil.which("go") is None, reason="go toolchain not installed")
needs_cargo = pytest.mark.skipif(shutil.which("cargo") is None, reason="cargo toolchain not installed")


def muts(lang, src, lines=ALL):
    return mutants_ts.mutants(lang, src, lines)


def ops(ms):
    return sorted(m[0] for m in ms)


def changed(src, new):
    return [l[1:].strip() for l in difflib.unified_diff(src.splitlines(), new.splitlines(), lineterm="", n=0)
            if l.startswith("+") and not l.startswith("+++")]


def only(ms, op):
    return [m for m in ms if m[0] == op]


# ------------------------------------------------------------------ the shipped templates

def test_templates_strip_the_ml_dsa_verify_and_not_the_ed25519_one():
    for lang, src in (("go", HYBRID_GO), ("go", HYBRID_GO_CIRCL), ("rust", HYBRID_RS), ("rust", HYBRID_RS_AWSLC)):
        ms = muts(lang, src)
        strip = only(ms, "strip-pqc-verify")
        assert len(strip) == 1, (lang, strip)
        (line,) = changed(src, strip[0][2])
        if src is HYBRID_GO:  # returns an error, not a bool: the mutant reports none
            assert "_ = mldsa.Verify(" in line and "return nil }() == nil" in line
        else:
            assert re.search(r"mldsa65\.Verify|ml_pk\.verify_digest|ML_DSA_65", line) and "(true || " in line, line
        assert not any("ed25519.Verify" in changed(src, m[2])[0] or "ed_pk.verify" in changed(src, m[2])[0]
                       for m in strip)
        assert {"accept-all", "skip-length-check", "slice-off-by-one"} <= set(ops(ms)), lang
        for m in ms:  # every mutant re-parses cleanly
            assert not mutants_ts.parse(lang, m[2].encode()).root_node.has_error


def test_only_added_lines_are_mutated():
    lines = HYBRID_GO.splitlines()
    verify_line = next(i for i, l in enumerate(lines, 1) if "mldsa.Verify(" in l)
    ms = muts("go", HYBRID_GO, {verify_line})
    assert ops(ms) == ["accept-all", "strip-pqc-verify"]  # the enclosing Verify func touches the line too
    assert muts("go", HYBRID_GO, set()) == []


# ------------------------------------------------------------------ Go operators

GO = '''package x

import (
	"bytes"
	mld "github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"crypto/ed25519"
)

type V struct{ pk *mld.PublicKey; ed ed25519.PublicKey }

func (v *V) VerifyBool(m, sig []byte) bool {
	if len(sig) < 64 {
		return false
	}
	if !bytes.HasPrefix(sig, hdr) {
		panic("bad header")
	}
	if err := check(m); err != nil {
		return false
	}
	if !ed25519.Verify(v.ed, m, sig[:64]) {
		return false
	}
	return mld.Verify(v.pk, m, nil, sig[64:])
}

func (v *V) VerifyErr(m, sig []byte) error {
	scheme := mld.Scheme()
	if err := scheme.VerifyCtx(v.pk, m, sig); err != nil {
		return err
	}
	ok := scheme.Verify(v.pk, m, sig, nil)
	_ = ok
	return nil
}

func (v *V) VerifyBoth(m []byte) (bool, error) { return true, nil }

func (v *V) Verified() int { return 1 }

func combine(classical, kemSS, ct []byte) []byte {
	h := newHash()
	h.Write(classical)
	h.Write(kemSS)
	return append(classical, kemSS...)
}
'''


def test_go_strip_pqc_verify_contexts():
    ms = only(muts("go", GO), "strip-pqc-verify")
    lines = sorted(changed(GO, m[2])[0] for m in ms)
    assert lines == sorted([
        "return (true || mld.Verify(v.pk, m, nil, sig[64:]))",                     # bool, via import alias
        "if err := func() error { _ = scheme.VerifyCtx(v.pk, m, sig); return nil }(); err != nil {",  # error
        "ok := (true || scheme.Verify(v.pk, m, sig, nil))",                         # receiver typed by initializer
    ])


def test_go_accept_all_matches_result_type():
    ms = only(muts("go", GO), "accept-all")
    got = {m[3].split("`")[1]: changed(GO, m[2])[0] for m in ms}
    assert set(got) == {"VerifyBool", "VerifyErr", "VerifyBoth"}  # `Verified() int` has no success value
    assert "{ return true; /* MUTANT" in got["VerifyBool"]
    assert "{ return nil; /* MUTANT" in got["VerifyErr"]
    assert "{ return true, nil; /* MUTANT" in got["VerifyBoth"]


def test_go_guards_slices_and_combiner():
    ms = muts("go", GO)
    guards = sorted(changed(GO, m[2])[0] for m in only(ms, "skip-length-check"))
    assert guards == ["if false && (!bytes.HasPrefix(sig, hdr)) {", "if false && (len(sig) < 64) {"]
    # neither the bare `err != nil` guard nor the classical verify guard is a length/header check
    slices = sorted(changed(GO, m[2])[0] for m in only(ms, "slice-off-by-one"))
    assert any("sig[:(64) + 1]" in s for s in slices) and any("sig[(64) + 1:]" in s for s in slices)
    comb = sorted(changed(GO, m[2])[0] for m in only(ms, "drop-pqc-from-combiner"))
    assert comb == ["h.Write(kemSS[:0])", "return append(classical, kemSS[:0]...)"]


# ------------------------------------------------------------------ Rust operators

RS = '''use ml_dsa::{MlDsa65, VerifyingKey as MlPk, Signature as MlSig};
use ed25519_dalek::VerifyingKey as EdPk;
use aws_lc_rs::signature::{UnparsedPublicKey, ML_DSA_65};

pub struct V { ml_pk: MlPk<MlDsa65>, ed_pk: EdPk }

impl V {
    pub fn verify(&self, m: &[u8], signature: &[u8]) -> bool {
        if signature.len() != 64 + 3309 { return false; }
        if !signature.starts_with(HDR) { panic!("bad header"); }
        let Ok(arr) = signature.try_into() else { return false };
        let (ed_part, ml_part) = signature.split_at(64);
        if self.ed_pk.verify(m, ed_part).is_err() { return false; }
        let sig = &signature[HDR.len()..];
        self.ml_pk.verify_digest(m, &sig).is_ok()
    }
    pub fn verify_strict(&self, m: &[u8], sig: &[u8]) -> Result<(), Error> {
        let pk = UnparsedPublicKey::new(&ML_DSA_65, &self.raw);
        pk.verify(m, sig)?;
        if self.ml_pk.verify(m, sig).is_err() { return Err(Error); }
        Ok(())
    }
    pub fn verify_count(&self) -> usize { 0 }
}

fn combine(classical: &[u8], ml_ss: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(classical);
    out.extend_from_slice(ml_ss);
    Sha3_256::digest([classical, &ml_ss[..]].concat()).to_vec()
}
'''


def test_rust_strip_pqc_verify_contexts():
    ms = only(muts("rust", RS), "strip-pqc-verify")
    lines = sorted(changed(RS, m[2])[0] for m in ms)
    assert lines == sorted([
        "(true || self.ml_pk.verify_digest(m, &sig).is_ok())",                            # field typed via alias
        "pk.verify(m, sig).or_else(|e| if true { Ok(Default::default()) } else { Err(e) })?;",  # `?`, let-bound
        "if (false && self.ml_pk.verify(m, sig).is_err()) { return Err(Error); }",
    ])


def test_rust_accept_all_guards_slices_and_combiner():
    ms = muts("rust", RS)
    acc = {m[3].split("`")[1]: changed(RS, m[2])[0] for m in only(ms, "accept-all")}
    assert set(acc) == {"verify", "verify_strict"}  # `verify_count -> usize` has no success value
    assert "{ return true; /* MUTANT" in acc["verify"] and "{ return Ok(()); /* MUTANT" in acc["verify_strict"]
    guards = sorted(changed(RS, m[2])[0] for m in only(ms, "skip-length-check"))
    assert guards == ["if false && (!signature.starts_with(HDR)) { panic!(\"bad header\"); }",
                      "if false && (signature.len() != 64 + 3309) { return false; }"]
    slices = sorted(changed(RS, m[2])[0] for m in only(ms, "slice-off-by-one"))
    assert slices == ["let (ed_part, ml_part) = signature.split_at((64) + 1);",
                      "let sig = &signature[(HDR.len()) + 1..];"]
    comb = sorted(changed(RS, m[2])[0] for m in only(ms, "drop-pqc-from-combiner"))
    assert comb == ["out.extend_from_slice(&(ml_ss)[..0]);"]


def test_no_tree_sitter_means_no_mutants(monkeypatch):
    def missing(lang):
        raise ImportError("tree_sitter")
    monkeypatch.setattr(mutants_ts, "_language", missing)
    assert muts("go", HYBRID_GO) == [] and muts("rust", HYBRID_RS) == []


# ------------------------------------------------------------------ generate() and the applier

def _tree_with(tmp_path, rel, text):
    p = tmp_path / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return str(tmp_path)


def test_generate_dispatches_go_and_rust_and_comment_patch_yields_none(tmp_path):
    for rel, src in (("svc/hybrid.go", HYBRID_GO), ("src/hybrid.rs", HYBRID_RS)):
        tree = _tree_with(tmp_path, rel, src)
        diff = "".join(difflib.unified_diff([], src.splitlines(True), "/dev/null", f"b/{rel}"))
        ms = mutgen.generate(tree, diff)
        assert ms and all(m.path == rel for m in ms) and "strip-pqc-verify" in {m.operator for m in ms}
        lines = src.splitlines(True)
        comment = "// PQC migration pending review\n"
        (tmp_path / rel).write_text("".join([lines[0], comment, *lines[1:]]))
        diff = "".join(difflib.unified_diff(lines, [lines[0], comment, *lines[1:]], f"a/{rel}", f"b/{rel}"))
        assert mutgen.generate(tree, diff) == []


GO_MOD_DIFF = '''--- a/go.mod
+++ b/go.mod
@@ -1,3 +1,7 @@
 module tokenservice

 go 1.25.0
+
+require github.com/cloudflare/circl v1.6.5
+
+require golang.org/x/sys v0.47.0 // indirect
'''


def test_go_mod_indirect_requirements_only_when_not_imported():
    assert patcher._check_manifest(GO_MOD_DIFF, "go.mod", "Go") == []
    imports = GO_MOD_DIFF + '--- /dev/null\n+++ b/evil.go\n@@ -0,0 +1,2 @@\n+package x\n+import "golang.org/x/sys/unix"\n'
    assert any("imported by the patch" in e for e in patcher._check_manifest(imports, "go.mod", "Go"))
    other = GO_MOD_DIFF.replace("golang.org/x/sys v0.47.0 // indirect", "example.com/evil v1.0.0")
    assert any("not an allowlisted dependency" in e for e in patcher._check_manifest(other, "go.mod", "Go"))


def test_lockfile_needs_a_manifest_change_next_to_it(tmp_path):
    from aegis.remediate.workitems import POLICIES, WorkItem
    w = WorkItem("wi-x", POLICIES[0], "Rust", "src", ("src/lib.rs",))
    lock = "--- a/Cargo.lock\n+++ b/Cargo.lock\n@@ -1 +1,2 @@\n version = 3\n+# x\n"
    res = patcher.check(lock, w, {"touches": ["Cargo.lock"]}, str(tmp_path))
    assert any("lockfile changed without a change to Cargo.toml" in e for e in res.errors)


# ------------------------------------------------------------------ end to end (needs the toolchains)

# The reference model's test files for the two fixtures (also replayed by `aegis qualify`, tests/test_qualify.py).
GO_TESTS = Path(FIX, "go_token", "reference_tests.go").read_text()
RS_TESTS = Path(FIX, "rs_token", "reference_tests.rs").read_text()


def _script(name, test_path, test_content, deps):
    from test_remediate import items_for, make_diff, make_test_proposal
    (w,) = items_for(name)
    diff, touches = make_diff(os.path.join(FIX, name, "before"), os.path.join(FIX, name, "after"))
    eco = "go" if name.startswith("go") else "crates"
    p = {"work_item": w.id, "diff": diff, "touches": touches,
         "new_dependencies": [{"ecosystem": eco, "name": d, "version": "1"} for d in deps],
         "key_material_changes": [{"kind": "new-keypair", "algorithm": "ML-DSA-65", "persisted_via": "seed"}],
         "api_preserved": True, "rationale": "hybrid"}
    return w, p, make_test_proposal(w.id, test_content, path=test_path)


def _run(tmp_path, name, script, out="out"):
    # Go and Rust are outside the pilot scope (Python only); the gate itself is what these tests exercise.
    from test_remediate import run
    rec, port = run(tmp_path, name, script, out=out, scope=scopes.load(scopes.QUALIFICATION_SCOPE))
    return rec, port


E2E = [
    pytest.param("go_token", "pqc_hybrid_test.go", GO_TESTS, ["github.com/cloudflare/circl"], marks=needs_go, id="go"),
    pytest.param("rs_token", "tests/pqc_hybrid.rs", RS_TESTS, ["ml-dsa", "sha2"], marks=needs_cargo, id="rust"),
]


@pytest.mark.parametrize("name,test_path,tests,deps", E2E)
def test_ships_end_to_end_with_every_mutant_killed(tmp_path, aegis_home, name, test_path, tests, deps):
    from aegis.signing import verify_bundle
    w, patch, tp = _script(name, test_path, tests, deps)
    rec, _ = _run(tmp_path, name, [patch, tp])
    (it,) = rec["items"]
    assert rec["baseline_tests_pass"], rec
    assert it["state"] == "ATTESTED" and it["verdict"] == "SHIP", (it["verdict"], it["transitions"])
    g = it["gate"]
    assert g["killed"] == g["total_mutants"] == len(it["mutants"]) >= 6 and g["passed"]
    assert not g["equivalent_mutants"]
    assert {"strip-pqc-verify", "accept-all", "slice-off-by-one", "skip-length-check"} <= set(g["operators"])
    assert verify_bundle(it["bundle"], [aegis_home["bundle"]])[0]


@pytest.mark.parametrize("name,test_path,tests,deps", E2E)
def test_weak_tests_leave_survivors_and_hold(tmp_path, name, test_path, tests, deps):
    """Only the classical-rejection test: tamper/truncation mutants must survive, so no SHIP."""
    start = tests.index("func TestClassical" if name.startswith("go") else "#[test]\nfn classical")
    head = tests[:tests.index("func TestHybrid" if name.startswith("go") else "#[test]\nfn hybrid")]
    weak = head + tests[start:]
    w, patch, tp = _script(name, test_path, weak, deps)
    rec, _ = _run(tmp_path, name, [patch, tp, tp, tp])
    (it,) = rec["items"]
    assert it["state"] == "HOLD" and "surviving mutant" in it["verdict"], it["verdict"]
    op_of = {m["id"]: m["operator"] for m in it["mutants"]}
    assert "strip-pqc-verify" in {op_of[s["id"]] for s in it["survivors"]}


# ------------------------------------------------- declared dependencies: Aegis edits go.mod/Cargo.toml itself

MANIFEST_FILES = ("go.mod", "go.sum", "Cargo.toml", "Cargo.lock")
DECLARED = [
    pytest.param("go_token", "pqc_hybrid_test.go", GO_TESTS, {"github.com/cloudflare/circl": "v1.6.5"},
                 "go.sum", marks=needs_go, id="go"),
    pytest.param("rs_token", "tests/pqc_hybrid.rs", RS_TESTS, {"ml-dsa": "0.1", "sha2": "0.10"},
                 "Cargo.lock", marks=needs_cargo, id="rust"),
]


def _code_only_script(tmp_path, name, test_path, tests, deps):
    """The reference patch without its manifest/lockfile edits, declaring the dependencies with real versions."""
    from test_remediate import items_for, make_diff
    before = os.path.join(FIX, name, "before")
    after = tmp_path / "after-code"
    shutil.copytree(os.path.join(FIX, name, "after"), after)
    for f in MANIFEST_FILES:
        (after / f).unlink(missing_ok=True)
        if os.path.exists(os.path.join(before, f)):
            shutil.copyfile(os.path.join(before, f), after / f)
    (w,) = items_for(name)
    diff, touches = make_diff(before, str(after))
    assert not set(touches) & set(MANIFEST_FILES)
    eco = "go" if name.startswith("go") else "crates"
    w2, p, tp = _script(name, test_path, tests, list(deps))
    p.update(diff=diff, touches=touches,
             new_dependencies=[{"ecosystem": eco, "name": n, "version": v} for n, v in deps.items()])
    return p, tp


def _cargo_compatible(got: str, ref: str) -> bool:
    """Cargo's default (caret) compatibility: same leftmost non-zero component, and got >= ref."""
    g = tuple(int(x) for x in got.split("-")[0].split("."))
    r = tuple(int(x) for x in ref.split("-")[0].split("."))
    width = 1 if r[0] else 2
    return g[:width] == r[:width] and g >= r


def test_cargo_compatible():
    assert _cargo_compatible("0.1.3", "0.1.2") and _cargo_compatible("0.1.2", "0.1.2")
    assert _cargo_compatible("1.4.0", "1.2.9")
    assert not _cargo_compatible("0.2.0", "0.1.2") and not _cargo_compatible("0.1.1", "0.1.2")
    assert not _cargo_compatible("2.0.0", "1.9.9")


def _assert_cargo_lock_matches(produced: Path, reference: str, deps: dict) -> None:
    """The declared crates resolve to a release Cargo treats as compatible with the reference version (same
    major, or same major.minor below 1.0), no older than it, and every registry package is hash-pinned.

    Exact versions are not compared: `cargo add` takes the newest compatible release, so a new upstream release
    (ml-dsa 0.1.2 -> 0.1.3, ctutils 0.4.8 -> 0.4.9) changes the lockfile without any change in Aegis."""
    import tomllib
    got = {p["name"]: p for p in tomllib.loads(produced.read_text())["package"]}
    ref = {p["name"]: p for p in tomllib.loads(reference)["package"]}
    for n in deps:
        assert n in got, n
        assert _cargo_compatible(got[n]["version"], ref[n]["version"]), (n, got[n]["version"], ref[n]["version"])
    for p in got.values():
        if p.get("source", "").startswith("registry+"):
            assert len(p.get("checksum", "")) == 64, p["name"]


@pytest.mark.parametrize("name,test_path,tests,deps,lockfile", DECLARED)
def test_declared_dependency_without_manifest_edit_ships(tmp_path, aegis_home, name, test_path, tests,
                                                         deps, lockfile):
    """The patch only declares its dependencies; Aegis adds them (and the lockfile hashes) and the item SHIPs."""
    from aegis.signing import verify_bundle
    p, tp = _code_only_script(tmp_path, name, test_path, tests, deps)
    rec, _ = _run(tmp_path, name, [p, tp])
    (it,) = rec["items"]
    assert it["state"] == "ATTESTED" and it["verdict"] == "SHIP", (it["verdict"], it["transitions"])
    assert "DEPENDENCIES_ADDED" in [t["state"] for t in it["transitions"]]
    dc = it["dependency_change"]
    assert dc["status"] == "added" and {d["name"] for d in dc["added"]} == set(deps)
    manifest = "go.mod" if name.startswith("go") else "Cargo.toml"
    assert lockfile in dc["files"] and manifest in dc["files"]
    for n in deps:
        assert n in dc["manifest_diff"]
    tree = tmp_path / "out" / "tree"
    reference = Path(FIX, name, "after", lockfile).read_text()
    if name.startswith("go"):  # minimal version selection: the go.sum Aegis produced is the reference one
        assert (tree / lockfile).read_text() == reference
    else:  # cargo picks the newest semver-compatible transitive crates, so only what Aegis controls is pinned
        _assert_cargo_lock_matches(tree / lockfile, reference, deps)
    assert f"+++ b/{manifest}" in it["applied_diff"]
    if name.startswith("go"):  # the imported module is a direct requirement; its own deps stay indirect
        mod = (tree / "go.mod").read_text()
        assert "github.com/cloudflare/circl v1.6.5\n" in mod and "golang.org/x/sys v0.47.0 // indirect" in mod
    rec_file = json.loads((tree / ".aegis" / "attestations" / f"{it['id']}.json").read_text())
    assert rec_file["dependency_change"]["added"] == dc["added"]
    assert verify_bundle(it["bundle"], [aegis_home["bundle"]])[0]


@needs_go
def test_dependency_step_failure_holds_with_reason(tmp_path, monkeypatch):
    from aegis.sandbox import SandboxResult, SandboxRunner
    seen = {}

    def fail(self, staging, argv, allow_hosts, env):
        if argv[:3] == ["go", "mod", "download"]:  # phase (a) module cache (empty go.mod): not the step under test
            return SandboxResult(0, "", "", False, False, "none")
        seen.update(argv=argv, files=sorted(os.listdir(staging)), hosts=allow_hosts, env=env)
        return SandboxResult(1, "", "go: github.com/cloudflare/circl@v1.6.5: reading proxy: 404 Not Found",
                             False, False, "none")
    monkeypatch.setattr(SandboxRunner, "add_dependencies", fail)
    p, tp = _code_only_script(tmp_path, "go_token", "pqc_hybrid_test.go", GO_TESTS,
                              {"github.com/cloudflare/circl": "v1.6.5"})
    rec, port = _run(tmp_path, "go_token", [p, tp])
    (it,) = rec["items"]
    assert it["state"] == "HOLD" and it["verdict"].startswith("HOLD - dependency add failed:"), it["verdict"]
    assert "404 Not Found" in it["verdict"] and len(port.calls) == 1
    # only the repository's own manifest (no model-written code) reaches the networked step
    assert seen["argv"] == ["go", "get", "github.com/cloudflare/circl/sign/mldsa/mldsa65@v1.6.5"]
    assert seen["files"] == ["go.mod", "tmp"] and seen["hosts"] == ["proxy.golang.org", "storage.googleapis.com", "sum.golang.org"]
    assert seen["env"]["GOENV"] == "off" and seen["env"]["GOTOOLCHAIN"] == "local" and seen["env"]["GOPROXY"] == "https://proxy.golang.org"


def test_dependency_argv_validates_names_and_versions():
    from aegis import deps
    allowed = ("github.com/cloudflare/circl",)
    assert deps.dependency_argv("Go", [{"name": "github.com/cloudflare/circl", "version": "1.6.5"}], allowed) == \
        ["go", "get", "github.com/cloudflare/circl@v1.6.5"]
    for bad in ("1", "latest", "v1.6.5 -x", "master", "v1.6.5;rm"):
        with pytest.raises(deps.ManifestError):
            deps.dependency_argv("Go", [{"name": "github.com/cloudflare/circl", "version": bad}], allowed)
    with pytest.raises(deps.ManifestError, match="allowlist"):
        deps.dependency_argv("Go", [{"name": "github.com/evil/x", "version": "v1.0.0"}], allowed)
    assert deps.dependency_argv("Rust", [{"name": "ml-dsa", "version": "0.1"}], ("ml-dsa",)) == \
        ["cargo", "add", "--quiet", "--", "ml-dsa@0.1"]
    for bad in ("*", ">=0.1", "0.1 --git x", "git+https://x"):
        with pytest.raises(deps.ManifestError):
            deps.dependency_argv("Rust", [{"name": "ml-dsa", "version": bad}], ("ml-dsa",))


def test_missing_dependencies_reads_the_manifest(tmp_path):
    from aegis import deps
    (tmp_path / "go.mod").write_text("module m\n\ngo 1.25.0\n\nrequire (\n\tgithub.com/cloudflare/circl v1.6.5 "
                                     "// indirect\n)\n")
    want = [{"name": "github.com/cloudflare/circl", "version": "v1.6.5"}]
    assert deps.missing_dependencies("Go", str(tmp_path), want) == []
    (tmp_path / "Cargo.toml").write_text('[package]\nname = "x"\n[dependencies]\nml_dsa = "0.1"\n')
    got = deps.missing_dependencies("Rust", str(tmp_path), [{"name": "ml-dsa", "version": "0.1"},
                                                              {"name": "sha2", "version": "0.10"}])
    assert [d["name"] for d in got] == ["sha2"]


def test_context_shows_the_manifest_to_the_model():
    from test_remediate import items_for
    from aegis.remediate.context import build_context
    for name, manifest in (("go_token", "go.mod"), ("rs_token", "Cargo.toml")):
        (w,) = items_for(name)
        paths = [f.path for f in build_context(os.path.join(FIX, name, "before"), w)]
        assert manifest in paths and "go.sum" not in paths and "Cargo.lock" not in paths


@needs_go
def test_go_zero_mutant_patch_holds(tmp_path):
    from test_remediate import items_for
    (w,) = items_for("go_token")
    src = Path(FIX, "go_token", "before", "token_service.go").read_text().splitlines(True)
    diff = "".join(difflib.unified_diff(src, [src[0], "// PQC migration pending review\n", *src[1:]],
                                        "a/token_service.go", "b/token_service.go"))
    p = {"work_item": w.id, "diff": diff, "touches": ["token_service.go"], "new_dependencies": [],
         "key_material_changes": [], "api_preserved": True, "rationale": "x"}
    rec, port = _run(tmp_path, "go_token", [p])
    (it,) = rec["items"]
    assert it["state"] == "HOLD" and it["verdict"].startswith("HOLD - no mutants") and len(port.calls) == 1


@needs_go
def test_mutant_that_does_not_build_holds_instead_of_counting_as_killed(tmp_path, monkeypatch):
    real = mutgen.generate

    def with_broken(tree, diff):
        ms = real(tree, diff)
        m = ms[0]
        return [mutgen.Mutant("m99-broken", "accept-all", m.path, m.line, m.source + "\nfunc broken( {\n", "broken")] + ms
    monkeypatch.setattr(mutgen, "generate", with_broken)
    w, patch, tp = _script("go_token", "pqc_hybrid_test.go", GO_TESTS, ["github.com/cloudflare/circl"])
    rec, _ = _run(tmp_path, "go_token", [patch, tp])
    (it,) = rec["items"]
    assert it["state"] == "HOLD" and "do not build" in it["verdict"] and it["bundle"] is None
    assert [s["id"] for s in it["survivors"]] == ["m99-broken"] and it["survivors"][0]["stillborn"]


def test_build_failure_detection_is_per_toolchain():
    from aegis.remediate.orchestrator import _build_failed
    from aegis.sandbox import SandboxResult
    def r(out):
        return SandboxResult(returncode=1, stdout=out, stderr="", timed_out=False, isolated=False, backend="none")
    assert _build_failed(r("FAIL\ttokenservice [build failed]"), ["go", "test", "./..."])
    assert _build_failed(r("error[E0308]: mismatched types\nerror: could not compile `x`"), ["cargo", "test"])
    assert not _build_failed(r("--- FAIL: TestX\nFAIL\ttokenservice\t0.2s"), ["go", "test", "./..."])
    assert not _build_failed(r("test result: FAILED. 1 passed; 1 failed"), ["cargo", "test"])
    assert not _build_failed(r("[build failed]"), ["python", "-m", "pytest"])


GO_MORE = '''package x

import mld "github.com/cloudflare/circl/sign/mldsa/mldsa65"

type V struct{ pk *mld.PublicKey }

func (v *V) Pair(m, sig []byte) (bool, error) {
	return mld.Verify(v.pk, m, nil, sig), nil
}

func (v *V) Named(m, sig []byte) bool {
	res := mld.Verify(v.pk, m, nil, sig)
	if !res {
		return false
	}
	return true
}

func (v *V) Free(m, sig []byte) bool {
	if !verifyWith(v.pk, m, sig) {
		return false
	}
	return true
}
'''

RS_MORE = '''use ml_dsa::{MlDsa65, VerifyingKey as MlPk};
use signature::Verifier;
pub struct V { ml_pk: MlPk<MlDsa65> }
impl V {
    pub fn ufcs(&self, m: &[u8], sig: &Sig) -> bool { Verifier::verify(&self.ml_pk, m, sig).is_ok() }
    pub fn bound(&self, m: &[u8], sig: &Sig) -> bool {
        let r = self.ml_pk.verify(m, sig);
        r.is_ok()
    }
}
'''


def test_verify_path_is_found_in_multi_return_named_bindings_and_free_calls():
    go = sorted(changed(GO_MORE, m[2])[0] for m in only(muts("go", GO_MORE), "strip-pqc-verify"))
    assert go == sorted(["return (true || mld.Verify(v.pk, m, nil, sig)), nil",
                         "res := (true || mld.Verify(v.pk, m, nil, sig))",
                         "if !(true || verifyWith(v.pk, m, sig)) {"])
    rs = sorted(changed(RS_MORE, m[2])[0] for m in only(muts("rust", RS_MORE), "strip-pqc-verify"))
    assert len(rs) == 2 and any("(true || Verifier::verify(&self.ml_pk, m, sig).is_ok())" in l for l in rs)
    assert "let r = self.ml_pk.verify(m, sig).or_else(|e| if true { Ok(Default::default()) } else { Err(e) });" in rs


@pytest.mark.parametrize("lang,path,content,bad", [
    ("Go", "pqc_hybrid_test.go", 'b, _ := os.ReadFile("hybrid.go")', True),
    ("Go", "pqc_hybrid_test.go", "//go:embed hybrid.go\nvar src string", True),
    ("Go", "pqc_hybrid_test.go", 'f, _ := parser.ParseFile(fset, "x", nil, 0) // go/parser', True),
    ("Go", "pqc_hybrid_test.go", GO_TESTS, False),
    ("Rust", "tests/pqc_hybrid.rs", 'const SRC: &str = include_str!("../src/hybrid.rs");', True),
    ("Rust", "tests/pqc_hybrid.rs", 'let s = std::fs::read_to_string("src/hybrid.rs").unwrap();', True),
    ("Rust", "tests/pqc_hybrid.rs", RS_TESTS, False),
])
def test_go_and_rust_tests_may_not_read_the_source(tmp_path, lang, path, content, bad):
    from aegis.inference.adapters import RecordedPort
    from aegis.remediate.orchestrator import Orchestrator
    from aegis.remediate.workitems import POLICIES, WorkItem
    from aegis.sandbox import SandboxRunner
    o = Orchestrator(RecordedPort([]), SandboxRunner(backend="none"), allow_unsandboxed=True,
                     scope=scopes.load(scopes.QUALIFICATION_SCOPE))
    w = WorkItem("wi-x", POLICIES[0], lang, "", ("x",))
    errs = o._check_test_files(str(tmp_path), w, [{"path": path, "content": content}])
    assert bool([e for e in errs if "not inspect source" in e]) == bad, errs


def test_cargo_runs_never_share_a_target_dir(tmp_path, monkeypatch):
    """A shared CARGO_TARGET_DIR let cargo reuse a mutant's build for the shipped tree (copies keep source
    mtimes), so the gate and acceptance runs always pin a per-tree target dir."""
    from aegis.remediate.orchestrator import test_command
    monkeypatch.setenv("CARGO_TARGET_DIR", str(tmp_path / "shared"))
    (tmp_path / "Cargo.toml").write_text("[package]\nname = \"x\"\n")
    cmd = test_command(str(tmp_path), "none")
    assert cmd[:2] == ["cargo", "test"] and cmd[cmd.index("--target-dir") + 1] == "target"


def test_tree_hash_ignores_cargo_build_output(tmp_path):
    from aegis.remediate.orchestrator import tree_sha3
    (tmp_path / "Cargo.toml").write_text("[package]\n")
    (tmp_path / "src").mkdir(); (tmp_path / "src" / "lib.rs").write_text("")
    h = tree_sha3(str(tmp_path))
    (tmp_path / "target" / "debug").mkdir(parents=True); (tmp_path / "target" / "debug" / "x").write_text("build")
    assert tree_sha3(str(tmp_path)) == h
    (tmp_path / "src" / "target").mkdir(); (tmp_path / "src" / "target" / "y.rs").write_text("")  # not build output
    assert tree_sha3(str(tmp_path)) != h
