//! Exit-code contract of the aegis-core binary (ADR 0001): 0 compliant, 1 violation, 2 error.
use std::path::PathBuf;
use std::process::Command;

fn core() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}
fn run(args: &[&str]) -> (i32, String) {
    let o = Command::new(env!("CARGO_BIN_EXE_aegis-core")).args(args).current_dir(core()).output().unwrap();
    (o.status.code().unwrap_or(-1), String::from_utf8(o.stdout).unwrap())
}

#[test]
fn compliant_tree_exits_0() {
    let (c, out) = run(&["check", "tests/fixtures/compliant", "--policy", "policy/strict.json"]);
    assert_eq!(c, 0, "{out}");
    assert!(out.contains("\"compliant\": true"));
}

#[test]
fn classical_kex_and_signature_exit_1() {
    let (c, out) = run(&["check", "tests/fixtures/violating", "--policy", "policy/strict.json"]);
    assert_eq!(c, 1, "{out}");
    assert!(out.contains("\"rule\": \"ECDH_X25519\"") && out.contains("\"rule\": \"RSA_KEYGEN\""));
    assert!(out.contains("\"tnfl_horizon\": \"long-lived\""), "release-signing key is long-lived TNFL");
}

#[test]
fn bad_policy_bad_path_and_bad_usage_exit_2() {
    assert_eq!(run(&["check", "tests/fixtures/violating", "--policy", "tests/fixtures/policy-malformed.json"]).0, 2);
    assert_eq!(run(&["check", "tests/fixtures/violating", "--policy", "missing.json"]).0, 2);
    assert_eq!(run(&["check", "no/such/dir", "--policy", "policy/strict.json"]).0, 2);
    assert_eq!(run(&["check", "policy", "--policy", "policy/strict.json"]).0, 2, "no supported source files");
    assert_eq!(run(&["scan"]).0, 2);
    assert_eq!(run(&["frobnicate"]).0, 2);
}

#[test]
fn output_is_byte_identical_across_runs() {
    let a = run(&["check", "tests/fixtures/violating", "--policy", "policy/strict.json"]).1;
    let b = run(&["check", "tests/fixtures/violating", "--policy", "policy/strict.json"]).1;
    assert_eq!(a, b);
    assert!(!a.contains(core().to_str().unwrap()));
}

#[test]
fn equiv_rejects_hybrid_kex_claimed_as_authentication() {
    assert_eq!(run(&["equiv", "tests/fixtures/claims/valid-fips.json"]).0, 0);
    let (c, out) = run(&["equiv", "tests/fixtures/claims/kex-as-auth.json"]);
    assert_eq!(c, 1);
    assert!(out.contains("E_KEX_NOT_AUTH"));
    let (c, out) = run(&["equiv", "tests/fixtures/claims/cnsa2-mismatch.json"]);
    assert_eq!(c, 1);
    assert!(out.contains("E_NOT_CNSA2") && !out.contains("E_CATEGORY"));
    assert_eq!(run(&["equiv", "tests/fixtures/policy-malformed.json"]).0, 2);
}

#[test]
fn assess_fails_transport_only_migration() {
    let (c, out) = run(&["assess", "tests/fixtures/kex-only"]);
    assert_eq!(c, 1, "{out}");
    assert!(out.contains("KEX_NOT_AUTH"));
    assert_eq!(run(&["assess", "tests/fixtures/compliant"]).0, 0);
}

#[test]
fn model_check_holds_and_is_deterministic() {
    let (c, a) = run(&["model-check"]);
    assert_eq!(c, 0, "{a}");
    assert!(a.contains("\"all_properties_hold\": true"));
    assert_eq!(a, run(&["model-check"]).1);
}
