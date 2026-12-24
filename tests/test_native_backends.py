"""--crypto-backend: the native, FIPS-capable targets (Go standard library, pyca/cryptography >= 48, aws-lc-rs) beside
the default Python and Rust libraries. Each one runs its real mutation gate here."""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from aegis import deps, go_template, levels, migrate, providers, rs_template
from aegis import scope as scopes
from aegis.hybrid_template import HYBRID_SIGNER
from aegis.kex_template import HYBRID_KEX
from aegis.remediate import patch as patcher
from aegis.remediate import rule_first
from aegis.remediate.orchestrator import Budgets, Orchestrator
from aegis.remediate.workitems import plan, policy_by_id
from aegis.sandbox import SandboxRunner
from aegis.scanner import scan_path

ROOT = Path(__file__).resolve().parents[1]
EX = ROOT / "examples"
FIX = ROOT / "tests" / "fixtures" / "remediation"
GO_KEX_ID = "X25519 -> HYBRID-X25519-MLKEM768 (Go)"


def _go127(tmp=[]):
    """Whether `go` can build a `go 1.27` module here: Go 1.27+, or an older one allowed to fetch that toolchain."""
    if not tmp:
        ok = False
        if shutil.which("go"):
            import tempfile
            with tempfile.TemporaryDirectory() as td:
                Path(td, "go.mod").write_text("module m\n\ngo 1.27.0\n")
                ok = subprocess.run(["go", "list", "crypto/mldsa"], cwd=td, capture_output=True).returncode == 0
        tmp.append(ok)
    return tmp[0]


@pytest.fixture
def go127():
    if not _go127():
        pytest.skip("Go 1.27 not available (crypto/mldsa)")


needs_cargo = pytest.mark.skipif(shutil.which("cargo") is None, reason="cargo toolchain not installed")


# ------------------------------------------------------------------ selecting a backend

def test_selection_is_normalized_and_per_language():
    assert providers.check("pyca") == "openssl" and providers.check("stdlib,rustcrypto,pqcrypto") == "pqcrypto"
    assert providers.check("aws-lc-rs, circl,pyca") == "openssl,circl,aws-lc-rs"
    sel = "circl"
    assert [providers.for_language(sel, x) for x in ("Python", "Go", "Rust")] == ["pqcrypto", "circl", "rustcrypto"]


@pytest.mark.parametrize("bad", ["", "boringssl", "pyca,pqcrypto", "stdlib,circl"])
def test_unknown_or_conflicting_backends_are_refused(bad):
    with pytest.raises(ValueError):
        providers.check(bad)


def test_go_defaults_to_the_standard_library():
    src = providers.source("Go", go_template.HYBRID_GO, "L3", providers.DEFAULT)
    assert '"crypto/mldsa"' in src and "circl" not in src
    assert "cloudflare/circl" in providers.source("Go", go_template.HYBRID_GO, "L3", "circl")
    assert "mldsa87" in providers.source("Go", go_template.HYBRID_GO, "L5", "circl")
    assert "aws_lc_rs" in providers.source("Rust", rs_template.HYBRID_RS, "L3", "aws-lc-rs")
    assert providers.source("Rust", rs_template.HYBRID_RS, "L3", "circl") == rs_template.HYBRID_RS
    with pytest.raises(ValueError, match="ML-KEM-512"):
        providers.source("Go", go_template.HYBRID_KEX_GO, "L1", providers.DEFAULT)


def test_pyca_refused_when_the_installed_version_lacks_the_algorithms(monkeypatch):
    monkeypatch.setattr(migrate, "_installed_cryptography", lambda: (47, 0, 0))
    with pytest.raises(SystemExit, match="cryptography >= 48"):
        migrate._backend("pyca", "Python")
    assert migrate._backend("auto", "Python") == "pqcrypto"
    monkeypatch.setattr(migrate, "_installed_cryptography", lambda: (48, 0, 0))
    assert migrate._backend("auto", "Python") == "openssl" and migrate._backend(None, "Python") == "pqcrypto"


# ------------------------------------------------------------------ the real gate, per target

def _migrate(kind, example, out, backend, policy="nist-default"):
    argv = [str(EX / example), str(out), "--policy", policy, *(["--crypto-backend", backend] if backend else [])]
    code = migrate.main(kind, argv)
    rec = json.loads((out / "aegis-run.json").read_text())
    gate = rec["mutation_gate"]
    assert gate["baseline_tests_pass"] and [m["status"] for m in gate["mutants"]] == ["KILLED"] * 3, gate
    assert code == 0 and rec["bundle"]["verdict"] == "SHIP"
    return rec


@pytest.mark.parametrize("policy,dsa,kem", [("nist-default", "ML-DSA-65", "ML-KEM-768"),
                                            ("cnsa-2.0", "ML-DSA-87", "ML-KEM-1024")])
def test_pyca_target_passes_its_gate(tmp_path, aegis_home, policy, dsa, kem):
    from aegis import keystore, signing
    if not os.path.exists(keystore.path(signing.KEY_FILES["ML-DSA-87"])):
        signing.keygen("ML-DSA-87")
    rec = _migrate("py-ed25519", "py-token-service", tmp_path / "sig", "pyca", policy)
    assert rec["crypto_backend"] == "openssl" and rec["bundle"]["policy_parameters"]["used"] == [dsa]
    rec = _migrate("py-x25519", "py-key-exchange", tmp_path / "kex", "pyca", policy)
    assert rec["bundle"]["policy_parameters"]["used"] == [kem]
    for f in ("sig/hybrid_signer.py", "kex/hybrid_kex.py"):
        src = (tmp_path / f).read_text()
        assert "from cryptography.hazmat.primitives.asymmetric import ml" in src and "from pqcrypto" not in src


def test_go_stdlib_signer_is_the_default_and_passes_its_gate(tmp_path, aegis_home, go127):
    rec = _migrate("go", "go-token-service", tmp_path / "o", None)
    assert rec["crypto_backend"] == "stdlib" and rec["refactor"]["pattern"] == "GO-ED25519-001"
    mod = (tmp_path / "o" / "go.mod").read_text()
    assert "go 1.27.0" in mod and "require" not in mod and not (tmp_path / "o" / "go.sum").exists()


@pytest.mark.skipif(shutil.which("go") is None, reason="go toolchain not installed")
def test_go_stdlib_key_exchange_passes_its_gate(tmp_path, aegis_home):
    rec = _migrate("go", "go-key-exchange", tmp_path / "o", None)
    assert rec["refactor"]["pattern"] == "GO-X25519-001"
    assert rec["bundle"]["policy_parameters"]["used"] == ["ML-KEM-768"]
    assert "go 1.24.0" in (tmp_path / "o" / "go.mod").read_text()


@needs_cargo
def test_aws_lc_rs_target_passes_its_gate(tmp_path, aegis_home):
    rec = _migrate("rs-ed25519", "rs-token-service", tmp_path / "o", "aws-lc-rs")
    assert rec["crypto_backend"] == "aws-lc-rs"
    manifest = (tmp_path / "o" / "Cargo.toml").read_text()
    assert 'aws-lc-rs = "1.20"' in manifest and 'fips = ["aws-lc-rs/fips"]' in manifest and "ml-dsa" not in manifest


def test_circl_is_refused_for_go_key_exchange(tmp_path):
    from aegis.refactor_go import refactor_go_x25519
    with pytest.raises(ValueError, match="standard library"):
        refactor_go_x25519(str(EX / "go-key-exchange"), str(tmp_path / "o"), "circl")


# A token signed by the circl signer (seed 09 00.. 00, payload "hello"): moving to a native library must keep it valid.
VECTOR = (ROOT / "tests" / "fixtures" / "native_backends" / "circl-token.hex")


def test_go_stdlib_writes_the_same_token_as_circl(tmp_path, go127):
    from aegis.refactor_go import refactor_go_ed25519
    out = tmp_path / "o"
    refactor_go_ed25519(str(EX / "go-token-service"), str(out))
    (out / "interop_test.go").write_text(
        'package tokenservice\n\nimport (\n\t"encoding/hex"\n\t"os"\n\t"strings"\n\t"testing"\n)\n\n'
        'func TestInterop(t *testing.T) {\n\traw, _ := os.ReadFile("token.hex")\n\tb, _ := hex.DecodeString(strings.TrimSpace(string(raw)))\n'
        '\ts := NewFromSeed([32]byte{9})\n\tif len(b) == 0 || !s.Verify([]byte("hello"), b) || string(s.Sign([]byte("hello"))) != string(b) {\n'
        '\t\tt.Fatal("not the circl token")\n\t}\n}\n')
    shutil.copy(VECTOR, out / "token.hex")
    r = subprocess.run(["go", "test", "-run", "TestInterop", "./..."], cwd=out, capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr


# ------------------------------------------------------------------ remediation

def test_go_minimum_and_directive_raise():
    assert providers.go_minimum([go_template.HYBRID_GO, go_template.HYBRID_KEX_GO]) == "1.27.0"
    assert providers.go_minimum([go_template.HYBRID_KEX_GO]) == "1.24.0"
    assert providers.go_minimum([go_template.HYBRID_GO_CIRCL]) is None
    up = deps.raise_go_directive_text
    assert up("module m\n\ngo 1.23 // why\n", "1.27.0") == "module m\n\ngo 1.27.0 // why\n"
    assert up("module m\n\ngo 1.27\n", "1.27.0") is None and up("module m\n\ngo 1.28.1\n", "1.27.0") is None
    assert up("module m\n", "1.27.0") is None and up("module m\n\ngo 1.9\n", "1.27.0") is not None


def test_go_x25519_has_its_own_policy_and_leaves_the_python_one_alone():
    inv = scan_path(str(EX / "go-key-exchange"))
    items, _ = plan(inv)
    assert [(i.policy.id, i.language) for i in items] == [(GO_KEX_ID, "Go")]
    assert policy_by_id("X25519 -> HYBRID-X25519-MLKEM768").languages == ("Python",)
    items, _ = plan(scan_path(str(EX / "py-key-exchange")))
    assert {i.policy.id for i in items} == {"X25519 -> HYBRID-X25519-MLKEM768"}
    # No ML-KEM-512 in crypto/mlkem: the findings are reported unplanned, the run does not crash.
    items, unplanned = plan(inv, "L1")
    assert items == [] and any("ML-KEM-512" in u["reason"] for u in unplanned)


@pytest.mark.parametrize("backend,name", [("pqcrypto", None), ("circl", "github.com/cloudflare/circl")])
def test_rule_first_go_dependencies_follow_the_backend(backend, name):
    root = str(FIX / "go_token" / "before")
    (w,) = plan(scan_path(root), crypto_provider=backend)[0]
    c = rule_first.candidate(root, w, {"findings": [{"pattern": "GO-ED25519-001", "role": "anchor"}]},
                             crypto_provider=backend)
    assert [d["name"] for d in c.new_dependencies] == ([name] if name else [])


def test_rule_first_rust_backend(tmp_path):
    root = str(FIX / "rs_token" / "before")
    (w,) = plan(scan_path(root), crypto_provider="aws-lc-rs")[0]
    assert "aws-lc-rs" in w.policy.task and "aws_lc_rs" in w.policy.examples["Rust"][1]
    c = rule_first.candidate(root, w, {"findings": [{"pattern": "RS-ED25519-001", "role": "anchor"}]},
                             crypto_provider="aws-lc-rs")
    assert [(d["name"], d["version"]) for d in c.new_dependencies] == [("aws-lc-rs", "1.20")]


def test_go_stdlib_template_ships_and_aegis_raises_the_go_directive(tmp_path, aegis_home, go127, monkeypatch):
    from aegis.inference.adapters import RecordedPort
    from test_remediate import PR_DESC, make_test_proposal
    # The sandbox never fetches a toolchain (GOTOOLCHAIN=local), so put a Go 1.27 one first on PATH.
    (tmp_path / "go.mod").write_text("module m\n\ngo 1.27.0\n")
    goroot = subprocess.run(["go", "env", "GOROOT"], cwd=tmp_path, capture_output=True, text=True).stdout.strip()
    monkeypatch.setenv("PATH", os.path.join(goroot, "bin") + os.pathsep + os.environ["PATH"])
    root = FIX / "go_token" / "before"
    (w,) = plan(scan_path(str(root)))[0]
    tests = (FIX / "go_token" / "reference_tests.go").read_text()
    port = RecordedPort([make_test_proposal(w.id, tests, path="pqc_hybrid_test.go"), PR_DESC])
    o = Orchestrator(port, SandboxRunner(backend="none"), Budgets(patch_attempts=1, test_attempts=1),
                     allow_unsandboxed=True, rule_first=True, scope=scopes.load(scopes.QUALIFICATION_SCOPE))
    (it,) = o.run(str(root), str(tmp_path / "out"))["items"]
    assert it["verdict"] == "SHIP" and it["patch_source"] == "rule:GO-ED25519-001", (it["verdict"], it["transitions"])
    change = it["dependency_change"]
    assert change["go_directive"] == "1.27.0" and change["added"] == [] and set(change["files"]) == {"go.mod"}
    assert "go 1.27.0" in (tmp_path / "out" / "tree" / "go.mod").read_text()
    assert it["gate"]["killed"] == it["gate"]["total_mutants"] >= 5


def test_a_model_may_not_raise_the_go_directive_itself():
    diff = "--- a/go.mod\n+++ b/go.mod\n@@ -1,3 +1,3 @@\n module m\n \n-go 1.23\n+go 1.27.0\n"
    assert patcher._check_manifest(diff, "go.mod", "Go") != []
    assert patcher._check_manifest(diff, "go.mod", "Go", go_raise=True) == []


def test_sandbox_image_has_the_toolchain_the_default_go_target_needs():
    text = (ROOT / "docker" / "sandbox-go.Dockerfile").read_text()
    assert "FROM golang:1.27-" in text and text == (ROOT / "aegis" / "data" / "sandbox-go.Dockerfile").read_text()


def test_defaults_do_not_change_python_or_rust_templates():
    for lang, t in (("Python", HYBRID_SIGNER), ("Python", HYBRID_KEX), ("Rust", rs_template.HYBRID_RS)):
        assert providers.source(lang, t, levels.DEFAULT, providers.DEFAULT) == t
