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

#[test]
fn candidate_rollback_and_dual_verify_contract() {
    let base = "tests/fixtures/candidate/base";
    let (c, out) = run(&["candidate", "tests/fixtures/candidate/good", "--base", base]);
    assert_eq!(c, 0, "{out}");
    assert!(out.contains("not executed by aegis-core"), "dual-verify is declared, never claimed as run");
    for (case, code) in [("stray-rollback", "E_ROLLBACK_NOT_INVERSE"), ("no-dual", "E_NO_DUAL_VERIFY"),
                         ("bad-script", "E_ROLLBACK_SCRIPT"), ("comment-only", "E_DUAL_VERIFY")] {
        let (c, out) = run(&["candidate", &format!("tests/fixtures/candidate/{case}"), "--base", base]);
        assert_eq!(c, 1, "{case}: {out}");
        assert!(out.contains(code), "{case}: {out}");
    }
    let (c, out) = run(&["candidate", "tests/fixtures/candidate/good", "--base", "tests/fixtures/compliant"]);
    assert_eq!(c, 1);
    assert!(out.contains("E_BASE_MISMATCH"));
    assert_eq!(run(&["candidate", "tests/fixtures/candidate/base", "--base", base]).0, 2, "no candidate.json");
}

#[test]
fn providers_contract() {
    let p = |f: &str| format!("tests/fixtures/providers/{f}.json");
    assert_eq!(run(&["providers", &p("ok")]).0, 0);
    for (case, code) in [("software", "E_UNVALIDATED"), ("not-default", "E_FIPS_NOT_DEFAULT"),
                         ("outside-boundary", "E_OUTSIDE_ASSERTED_BOUNDARY"), ("tpm2", "E_NO_BINDING"),
                         ("pin-mismatch", "E_MODULE_MISMATCH"), ("optional-fips", "E_FIPS_NOT_DEFAULT"),
                         ("list-only", "E_NO_CNF_EVIDENCE")] {
        let (c, out) = run(&["providers", &p(case)]);
        assert_eq!(c, 1, "{case}: {out}");
        assert!(out.contains(code), "{case}: {out}");
    }
    assert_eq!(run(&["providers", &p("software"), "--deployment", "development"]).0, 0, "warning only in development");
    assert_eq!(run(&["providers", &p("unknown-class")]).0, 2);
    assert_eq!(run(&["providers", &p("ok"), "--deployment", "staging"]).0, 2);
    assert_eq!(run(&["providers", "missing.json"]).0, 2);
}

#[test]
fn reports_never_claim_validation() {
    let re = regex::Regex::new(r"(?i)\bvalidated\b").unwrap();
    for args in [vec!["providers", "tests/fixtures/providers/ok.json"],
                 vec!["providers", "tests/fixtures/providers/software.json"],
                 vec!["providers", "tests/fixtures/providers/tpm2.json"]] {
        let out = run(&args).1;
        for m in re.find_iter(&out) {
            let before = &out[..m.start()];
            assert!(before.ends_with("not ") || before.ends_with("un") || before.ends_with("software-un"),
                    "report claims validation near {:?}", &out[m.start().saturating_sub(40)..m.end()]);
        }
        assert!(out.contains("operator-asserted"));
    }
}

#[test]
fn registry_is_embedded_and_stable() {
    let (c, out) = run(&["registry"]);
    assert_eq!(c, 0);
    assert!(out.contains("\"schema\": \"aegis-registry/v1\""));
    assert_eq!(out, run(&["registry"]).1);
}

#[test]
fn cbom_and_sarif_match_golden_files_byte_for_byte() {
    // Regenerate after an intended change: aegis-core cbom|sarif tests/fixtures/violating > tests/fixtures/export/…
    for (cmd, golden) in [("cbom", "violating.cdx.json"), ("sarif", "violating.sarif.json")] {
        let (code, out) = run(&[cmd, "tests/fixtures/violating"]);
        assert_eq!(code, 0, "{cmd}");
        let want = std::fs::read_to_string(core().join("tests/fixtures/export").join(golden)).unwrap();
        assert_eq!(out, want, "{cmd} output drifted from tests/fixtures/export/{golden}");
        assert!(!out.contains("/Users/") && !out.contains("/home/") && !out.contains("serialNumber")
                && !out.contains("timestamp"), "{cmd}: no absolute paths, serial number or clock");
    }
    for cmd in ["cbom", "sarif"] {
        assert_eq!(run(&[cmd, "tests/fixtures/does-not-exist"]).0, 2, "{cmd}: an export error is 2, never 1");
        assert_eq!(run(&[cmd, "tests/fixtures/compliant"]).0, 0, "{cmd}: exports are not verdicts");
    }
}
