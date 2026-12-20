//! aegis-policy: policy-as-code for the Aegis-PQC Deterministic Core (ADR 0001).
//!
//! A policy names which rules are violations, from which severity, which paths are out of scope, and which
//! individual findings are waived (each with a mandatory reason). Evaluation is a pure function of
//! (inventory, policy): no heuristics, no clocks, no network. The CLI maps the result to exit codes:
//! 0 compliant, 1 violation, 2 the policy or input could not be evaluated (fail closed).

use aegis_detect::{sha256_hex, Finding, Inventory, LineRef, RuleSet};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

pub mod candidate;
pub mod matrix;
pub mod patch;
pub mod providers;
pub mod registry;
pub mod transition;

pub const SCHEMA: &str = "aegis-policy/v1";

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Waiver {
    pub rule: String,
    pub path: String,
    #[serde(default)]
    pub line: Option<usize>,
    pub reason: String,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub schema: String,
    pub deny_rules: Vec<String>,
    #[serde(default)]
    pub min_severity: u8,
    #[serde(default)]
    pub exclude_paths: Vec<String>,
    #[serde(default)]
    pub waivers: Vec<Waiver>,
    #[serde(default = "yes")]
    pub fail_on_stale_waivers: bool,
    /// Lines too long to match (over the rule table's max_line_chars) are violations unless this is true.
    #[serde(default)]
    pub allow_long_lines: bool,
}

fn yes() -> bool {
    true
}

#[derive(Serialize, Debug)]
pub struct Report {
    pub tool: &'static str,
    pub version: &'static str,
    pub policy_schema: &'static str,
    pub policy_sha256: String,
    pub rules_sha256: String,
    pub tree_sha256: String,
    pub findings_sha256: String,
    pub compliant: bool,
    pub exit_code: i32,
    pub finding_count: usize,
    pub excluded_count: usize,
    pub violation_count: usize,
    pub waived_count: usize,
    pub stale_waivers: Vec<Waiver>,
    pub unmatched_long_lines: Vec<LineRef>,
    pub violations: Vec<Finding>,
    pub waived: Vec<WaivedFinding>,
}

#[derive(Serialize, Debug)]
pub struct WaivedFinding {
    pub finding: Finding,
    pub reason: String,
}

/// Parse and validate a policy. Any problem is an error (exit 2): a policy that cannot be read exactly as written
/// is never evaluated leniently.
pub fn load(text: &str, rules: &RuleSet) -> Result<(Policy, String), String> {
    let p: Policy = serde_json::from_str(text).map_err(|e| format!("policy: {e}"))?;
    if p.schema != SCHEMA {
        return Err(format!("policy: schema must be {SCHEMA:?}, got {:?}", p.schema));
    }
    let known: BTreeSet<&str> = rules.ids().into_iter().collect();
    let mut seen = BTreeSet::new();
    for r in &p.deny_rules {
        if !known.contains(r.as_str()) {
            return Err(format!("policy: deny_rules names unknown rule {r:?}"));
        }
        if !seen.insert(r.as_str()) {
            return Err(format!("policy: deny_rules lists {r:?} twice"));
        }
    }
    for x in &p.exclude_paths {
        if x.is_empty() || x.starts_with('/') || x.contains('\\') || x.split('/').any(|s| s == "..") {
            return Err(format!("policy: exclude_paths entry {x:?} must be a relative '/'-separated prefix"));
        }
    }
    let mut wseen = BTreeSet::new();
    for w in &p.waivers {
        if !known.contains(w.rule.as_str()) {
            return Err(format!("policy: waiver names unknown rule {:?}", w.rule));
        }
        if w.reason.trim().is_empty() {
            return Err(format!("policy: waiver for {} {} has no reason", w.rule, w.path));
        }
        if w.path.is_empty() {
            return Err("policy: waiver has an empty path".into());
        }
        if !wseen.insert((w.rule.clone(), w.path.clone(), w.line)) {
            return Err(format!("policy: duplicate waiver {} {} {:?}", w.rule, w.path, w.line));
        }
    }
    Ok((p, sha256_hex(text.as_bytes())))
}

/// Refuse to evaluate an inventory that did not see the whole tree (exit 2): an unreadable path, or no supported
/// source file at all (wrong path, or a language the rules do not cover), must never read as compliant.
pub fn preflight(inv: &Inventory) -> Result<(), String> {
    if !inv.skipped_unreadable.is_empty() {
        return Err(format!(
            "{} path(s) could not be read, refusing to evaluate: {}",
            inv.skipped_unreadable.len(),
            inv.skipped_unreadable.iter().take(5).cloned().collect::<Vec<_>>().join(", ")
        ));
    }
    if inv.files_scanned == 0 {
        return Err("no supported source files under the scanned path, refusing to evaluate".into());
    }
    Ok(())
}

fn excluded(path: &str, prefixes: &[String]) -> bool {
    prefixes.iter().any(|x| {
        let x = x.trim_end_matches('/');
        path == x || path.starts_with(&format!("{x}/"))
    })
}

fn waiver_hits(w: &Waiver, f: &Finding) -> bool {
    w.rule == f.rule && w.path == f.file && w.line.map_or(true, |l| l == f.line)
}

pub fn evaluate(inv: &Inventory, p: &Policy, policy_sha256: &str) -> Report {
    let deny: BTreeSet<&str> = p.deny_rules.iter().map(|s| s.as_str()).collect();
    let mut used = vec![false; p.waivers.len()];
    let (mut violations, mut waived, mut excl) = (Vec::new(), Vec::new(), 0usize);
    for f in &inv.findings {
        if excluded(&f.file, &p.exclude_paths) {
            excl += 1;
            continue;
        }
        if !deny.contains(f.rule.as_str()) || f.severity < p.min_severity {
            continue;
        }
        match p.waivers.iter().position(|w| waiver_hits(w, f)) {
            Some(i) => {
                used[i] = true;
                waived.push(WaivedFinding { finding: f.clone(), reason: p.waivers[i].reason.clone() });
            }
            None => violations.push(f.clone()),
        }
    }
    let stale: Vec<Waiver> =
        p.waivers.iter().zip(&used).filter(|(_, u)| !**u).map(|(w, _)| w.clone()).collect();
    let long: Vec<LineRef> = if p.allow_long_lines {
        Vec::new()
    } else {
        inv.skipped_long_lines.iter().filter(|l| !excluded(&l.file, &p.exclude_paths)).cloned().collect()
    };
    let compliant =
        violations.is_empty() && long.is_empty() && !(p.fail_on_stale_waivers && !stale.is_empty());
    Report {
        tool: "aegis-core",
        version: env!("CARGO_PKG_VERSION"),
        policy_schema: SCHEMA,
        policy_sha256: policy_sha256.to_string(),
        rules_sha256: inv.rules_sha256.clone(),
        tree_sha256: inv.tree_sha256.clone(),
        findings_sha256: inv.findings_sha256.clone(),
        compliant,
        exit_code: if compliant { 0 } else { 1 },
        finding_count: inv.finding_count,
        excluded_count: excl,
        violation_count: violations.len(),
        waived_count: waived.len(),
        stale_waivers: stale,
        unmatched_long_lines: long,
        violations,
        waived,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn rs() -> RuleSet {
        RuleSet::embedded().unwrap()
    }

    fn tree(files: &[(&str, &str)]) -> std::path::PathBuf {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!("aegis_policy_{n}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        for (p, t) in files {
            let f = d.join(p);
            fs::create_dir_all(f.parent().unwrap()).unwrap();
            fs::write(f, t).unwrap();
        }
        d
    }

    const STRICT: &str = r#"{"schema":"aegis-policy/v1","deny_rules":["RSA_KEYGEN","ECDSA","ED25519","ECDH_X25519","DSA_DH"]}"#;

    #[test]
    fn rejects_unknown_rule_unknown_field_and_reasonless_waiver() {
        let r = rs();
        assert!(load(r#"{"schema":"aegis-policy/v1","deny_rules":["NOPE"]}"#, &r).is_err());
        assert!(load(r#"{"schema":"aegis-policy/v1","deny_rules":[],"typo":1}"#, &r).is_err());
        assert!(load(r#"{"schema":"aegis-policy/v2","deny_rules":[]}"#, &r).is_err());
        assert!(load(
            r#"{"schema":"aegis-policy/v1","deny_rules":[],"waivers":[{"rule":"ECDSA","path":"a","reason":" "}]}"#,
            &r
        )
        .is_err());
        assert!(load(r#"{"schema":"aegis-policy/v1","deny_rules":[],"exclude_paths":["../x"]}"#, &r).is_err());
    }

    #[test]
    fn classical_signature_is_a_violation_and_clean_tree_is_compliant() {
        let r = rs();
        let (p, h) = load(STRICT, &r).unwrap();
        let bad = tree(&[("svc/sign.py", "from cryptography.hazmat.primitives.asymmetric import ed25519\n")]);
        let rep = evaluate(&aegis_detect::scan(&bad, &r).unwrap(), &p, &h);
        assert!(!rep.compliant);
        assert_eq!(rep.exit_code, 1);
        assert_eq!(rep.violations[0].rule, "ED25519");
        let good = tree(&[("svc/sign.py", "from pqcrypto.sign import ml_dsa_65\n"), ("svc/b.py", "x = 1\n")]);
        let rep = evaluate(&aegis_detect::scan(&good, &r).unwrap(), &p, &h);
        assert!(rep.compliant);
        assert_eq!(rep.exit_code, 0);
    }

    #[test]
    fn waivers_and_exclusions_are_exact_and_stale_waivers_fail() {
        let r = rs();
        let d = tree(&[("a/k.go", "rsa.GenerateKey() // RSA\n"), ("vendored/x.go", "ecdsa.Sign() // ecdsa\n")]);
        let inv = aegis_detect::scan(&d, &r).unwrap();
        let pol = r#"{"schema":"aegis-policy/v1","deny_rules":["RSA_KEYGEN","ECDSA"],"exclude_paths":["vendored/"],
            "waivers":[{"rule":"RSA_KEYGEN","path":"a/k.go","line":1,"reason":"HSM-bound until 2027-Q2 cutover"}]}"#;
        let (p, h) = load(pol, &r).unwrap();
        let rep = evaluate(&inv, &p, &h);
        assert!(rep.compliant, "{rep:?}");
        assert_eq!((rep.waived_count, rep.excluded_count), (1, 1));
        let pol_stale = r#"{"schema":"aegis-policy/v1","deny_rules":["RSA_KEYGEN"],"exclude_paths":["vendored"],
            "waivers":[{"rule":"RSA_KEYGEN","path":"a/k.go","line":1,"reason":"r"},
                       {"rule":"RSA_KEYGEN","path":"gone.go","reason":"r"}]}"#;
        let (p, h) = load(pol_stale, &r).unwrap();
        let rep = evaluate(&inv, &p, &h);
        assert!(!rep.compliant);
        assert_eq!(rep.stale_waivers.len(), 1);
    }

    #[test]
    fn unreadable_and_empty_trees_are_refused_not_compliant() {
        let r = rs();
        let empty = tree(&[]);
        fs::create_dir_all(&empty).unwrap();
        assert!(preflight(&aegis_detect::scan(&empty, &r).unwrap()).is_err());
        let other = tree(&[("App.kt", "val k = RSA()\n")]);
        assert!(preflight(&aegis_detect::scan(&other, &r).unwrap()).is_err(), "unsupported-only tree");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let d = tree(&[("ok.py", "x = 1\n"), ("secret.py", "RSA\n")]);
            let f = d.join("secret.py");
            fs::set_permissions(&f, fs::Permissions::from_mode(0o000)).unwrap();
            if fs::read(&f).is_err() {
                // (skipped when running as root, e.g. inside the build container, where mode 000 is still readable)
                let inv = aegis_detect::scan(&d, &r).unwrap();
                assert_eq!(inv.skipped_unreadable, vec!["secret.py".to_string()]);
                assert!(preflight(&inv).is_err());
            }
            fs::set_permissions(&f, fs::Permissions::from_mode(0o644)).unwrap();
        }
    }

    #[test]
    fn long_line_hiding_a_classical_call_is_a_violation_unless_allowed() {
        let r = rs();
        let line = format!("{}rsa.GenerateKey() // RSA\n", "x".repeat(2001));
        let d = tree(&[("k.go", line.as_str())]);
        let inv = aegis_detect::scan(&d, &r).unwrap();
        assert_eq!(inv.finding_count, 0);
        assert!(preflight(&inv).is_ok());
        let (p, h) = load(r#"{"schema":"aegis-policy/v1","deny_rules":["RSA_KEYGEN"]}"#, &r).unwrap();
        let rep = evaluate(&inv, &p, &h);
        assert!(!rep.compliant && rep.unmatched_long_lines.len() == 1);
        let (p, h) =
            load(r#"{"schema":"aegis-policy/v1","deny_rules":["RSA_KEYGEN"],"allow_long_lines":true}"#, &r).unwrap();
        assert!(evaluate(&inv, &p, &h).compliant);
    }

    #[test]
    fn min_severity_filters_below_threshold() {
        let r = rs();
        let d = tree(&[("h.py", "hashlib.md5(b)\n")]);
        let inv = aegis_detect::scan(&d, &r).unwrap();
        let (p, h) = load(r#"{"schema":"aegis-policy/v1","deny_rules":["SHA1_MD5"],"min_severity":7}"#, &r).unwrap();
        assert!(evaluate(&inv, &p, &h).compliant);
        let (p, h) = load(r#"{"schema":"aegis-policy/v1","deny_rules":["SHA1_MD5"]}"#, &r).unwrap();
        assert!(!evaluate(&inv, &p, &h).compliant);
    }
}
