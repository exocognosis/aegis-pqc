//! Algorithm-level mode equivalence (ADR 0001, Phase 2). The matrix is `core/policy/mode-matrix.json`, embedded and
//! hashed. Key establishment (`kex`) and authentication (`auth`) are separate modes and never substitute for each
//! other: a hybrid ML-KEM key exchange does not migrate certificates, code signing, tokens or artifact signatures.
//!
//! Two checks:
//! - `check_claims`: a written migration claim ("replace X with Y for purpose P under profile F") is valid only if
//!   every rule holds. Error codes are stable strings so reports diff cleanly.
//! - `assess`: a source tree whose key establishment shows PQC but whose authentication is still only classical
//!   fails `KEX_NOT_AUTH` ("transport migrated, authentication not migrated").
//!
//! This layer is distinct from `aegis/mode_equivalence.py` (Layer 1), which judges mode *semantics* (hedged vs
//! deterministic signatures, key-exchange shape) and stays the Python reference.

use aegis_detect::{grep, sha256_hex, Inventory, LineRef, RuleSet};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

pub const MATRIX_JSON: &str = include_str!("../../../policy/mode-matrix.json");
pub const CLAIMS_SCHEMA: &str = "aegis-claims/v1";

#[derive(Deserialize, Serialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Classical {
    pub id: String,
    pub mode: String,
    pub nist_category: u8,
    pub family: String,
}

#[derive(Deserialize, Serialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub id: String,
    pub mode: String,
    pub standard: String,
    pub nist_category: u8,
    pub cnsa2: bool,
    pub hybrid: bool,
    #[serde(default)]
    pub firmware_only: bool,
    #[serde(default)]
    pub tls_group: Option<u16>,
    /// IKEv2 Transform Type 4 / ADDKE Key Exchange Method ID (IANA), when the target is an IKEv2 key exchange.
    #[serde(default)]
    pub ike_ke: Option<u16>,
    #[serde(default)]
    pub ssh_kex: bool,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Deserialize, Serialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub min_category: u8,
    pub require_cnsa2: bool,
    pub require_nist_standard: bool,
    pub allow_hybrid: bool,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct Marker {
    mode: String,
    pattern: String,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct MatrixFile {
    schema: String,
    #[allow(dead_code)]
    note: String,
    classical: Vec<Classical>,
    targets: Vec<Target>,
    profiles: BTreeMap<String, Profile>,
    rule_modes: BTreeMap<String, Vec<String>>,
    pqc_markers: Vec<Marker>,
}

pub struct Matrix {
    pub classical: Vec<Classical>,
    pub targets: Vec<Target>,
    pub profiles: BTreeMap<String, Profile>,
    pub rule_modes: BTreeMap<String, Vec<String>>,
    markers: Vec<(String, Regex)>,
    pub sha256: String,
}

fn mode_ok(m: &str) -> bool {
    m == "kex" || m == "auth"
}

impl Matrix {
    pub fn embedded(rules: &RuleSet) -> Result<Matrix, String> {
        Matrix::from_json(MATRIX_JSON, rules)
    }

    pub fn from_json(text: &str, rules: &RuleSet) -> Result<Matrix, String> {
        let f: MatrixFile = serde_json::from_str(text).map_err(|e| format!("matrix: {e}"))?;
        if f.schema != "aegis-mode-matrix/v1" {
            return Err(format!("matrix: unsupported schema {:?}", f.schema));
        }
        let mut ids = BTreeSet::new();
        for c in &f.classical {
            if !mode_ok(&c.mode) || !ids.insert(c.id.clone()) {
                return Err(format!("matrix: bad or duplicate classical entry {}", c.id));
            }
        }
        for t in &f.targets {
            if !mode_ok(&t.mode) || !ids.insert(t.id.clone()) {
                return Err(format!("matrix: bad or duplicate target entry {}", t.id));
            }
            if t.cnsa2 && t.nist_category < 5 {
                return Err(format!("matrix: {} marked CNSA 2.0 below category 5", t.id));
            }
        }
        let known: BTreeSet<&str> = rules.ids().into_iter().collect();
        for (r, modes) in &f.rule_modes {
            if !known.contains(r.as_str()) || modes.is_empty() || !modes.iter().all(|m| mode_ok(m)) {
                return Err(format!("matrix: rule_modes entry {r:?} invalid"));
            }
        }
        let mut markers = Vec::new();
        for m in f.pqc_markers {
            if !mode_ok(&m.mode) {
                return Err(format!("matrix: marker mode {:?}", m.mode));
            }
            markers.push((m.mode, Regex::new(&m.pattern).map_err(|e| format!("matrix: marker: {e}"))?));
        }
        if !f.profiles.contains_key("fips") || !f.profiles.contains_key("cnsa2") {
            return Err("matrix: profiles fips and cnsa2 are required".into());
        }
        Ok(Matrix {
            classical: f.classical,
            targets: f.targets,
            profiles: f.profiles,
            rule_modes: f.rule_modes,
            markers,
            sha256: sha256_hex(text.as_bytes()),
        })
    }

    pub fn target(&self, id: &str) -> Option<&Target> {
        self.targets.iter().find(|t| t.id == id)
    }
    pub fn classical(&self, id: &str) -> Option<&Classical> {
        self.classical.iter().find(|c| c.id == id)
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Claims

#[derive(Deserialize, Serialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Claim {
    pub from: String,
    pub to: String,
    pub purpose: String,
    #[serde(default)]
    pub context: Option<String>,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Claims {
    pub schema: String,
    pub profile: String,
    pub claims: Vec<Claim>,
}

#[derive(Serialize, Debug)]
pub struct ClaimResult {
    pub claim: Claim,
    pub ok: bool,
    pub errors: Vec<String>,
}

#[derive(Serialize, Debug)]
pub struct ClaimsReport {
    pub tool: &'static str,
    pub check: &'static str,
    pub matrix_sha256: String,
    pub claims_sha256: String,
    pub profile: String,
    pub compliant: bool,
    pub exit_code: i32,
    pub results: Vec<ClaimResult>,
}

pub fn load_claims(text: &str, m: &Matrix) -> Result<Claims, String> {
    let c: Claims = serde_json::from_str(text).map_err(|e| format!("claims: {e}"))?;
    if c.schema != CLAIMS_SCHEMA {
        return Err(format!("claims: schema must be {CLAIMS_SCHEMA:?}"));
    }
    if !m.profiles.contains_key(&c.profile) {
        return Err(format!("claims: unknown profile {:?}", c.profile));
    }
    if c.claims.is_empty() {
        return Err("claims: no claims".into());
    }
    for cl in &c.claims {
        if !mode_ok(&cl.purpose) {
            return Err(format!("claims: purpose must be kex or auth, got {:?}", cl.purpose));
        }
        if let Some(x) = &cl.context {
            if x != "firmware" && x != "general" {
                return Err(format!("claims: context must be firmware or general, got {x:?}"));
            }
        }
    }
    Ok(c)
}

/// Every rule that a claim breaks, in a fixed order. Empty means the claim is valid.
pub fn claim_errors(cl: &Claim, m: &Matrix, profile: &Profile) -> Vec<String> {
    let mut e = Vec::new();
    let from = m.classical(&cl.from);
    if from.is_none() {
        e.push(format!("E_UNKNOWN_FROM: {} is not a classical primitive in the matrix", cl.from));
    }
    if let Some(f) = from {
        if f.mode != cl.purpose {
            e.push(format!("E_FROM_MODE: {} is {} , claim purpose is {}", f.id, f.mode, cl.purpose));
        }
    }
    if m.classical(&cl.to).is_some() {
        e.push(format!("E_TARGET_CLASSICAL: {} is itself quantum-vulnerable", cl.to));
        return e;
    }
    let Some(t) = m.target(&cl.to) else {
        e.push(format!("E_UNKNOWN_TO: {} is not a target in the matrix", cl.to));
        return e;
    };
    if t.mode != cl.purpose {
        e.push(if cl.purpose == "auth" {
            format!(
                "E_KEX_NOT_AUTH: {} is key establishment; it does not migrate authentication \
                 (certificates, signatures, tokens, artifacts stay classical)",
                t.id
            )
        } else {
            format!("E_AUTH_NOT_KEX: {} is a signature scheme; it does not provide key establishment", t.id)
        });
    }
    e.extend(target_errors(t, profile, from.map_or(0, |f| f.nist_category), cl.context.as_deref()));
    e
}

/// Profile rules for a target on its own (used by claims and by aegis-probe for a negotiated algorithm).
pub fn target_errors(t: &Target, profile: &Profile, from_category: u8, context: Option<&str>) -> Vec<String> {
    let mut e = Vec::new();
    let need = profile.min_category.max(from_category);
    if t.nist_category < need {
        e.push(format!("E_CATEGORY: {} is NIST category {}, need >= {}", t.id, t.nist_category, need));
    }
    if profile.require_nist_standard && t.standard.starts_with("none") {
        e.push(format!("E_NOT_STANDARD: {} is not NIST-standardized", t.id));
    }
    if profile.require_cnsa2 && !t.cnsa2 {
        e.push(format!("E_NOT_CNSA2: {} is not a CNSA 2.0 algorithm", t.id));
    }
    if !profile.allow_hybrid && t.hybrid {
        e.push(format!("E_HYBRID: profile does not accept hybrid {}", t.id));
    }
    if t.firmware_only && context != Some("firmware") {
        e.push(format!("E_FIRMWARE_ONLY: {} (stateful hash-based) is approved for firmware/software signing only", t.id));
    }
    e
}

pub fn check_claims(c: &Claims, m: &Matrix, claims_sha256: &str) -> ClaimsReport {
    let profile = &m.profiles[&c.profile];
    let results: Vec<ClaimResult> = c
        .claims
        .iter()
        .map(|cl| {
            let errors = claim_errors(cl, m, profile);
            ClaimResult { claim: cl.clone(), ok: errors.is_empty(), errors }
        })
        .collect();
    let compliant = results.iter().all(|r| r.ok);
    ClaimsReport {
        tool: "aegis-core",
        check: "equiv",
        matrix_sha256: m.sha256.clone(),
        claims_sha256: claims_sha256.into(),
        profile: c.profile.clone(),
        compliant,
        exit_code: if compliant { 0 } else { 1 },
        results,
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Tree assessment

#[derive(Serialize, Debug, PartialEq, Eq)]
pub struct ModeState {
    pub classical_sites: usize,
    pub pqc_sites: usize,
    /// none | classical | mixed | pqc
    pub state: &'static str,
    pub pqc_examples: Vec<LineRef>,
}

#[derive(Serialize, Debug)]
pub struct Assessment {
    pub tool: &'static str,
    pub check: &'static str,
    pub matrix_sha256: String,
    pub rules_sha256: String,
    pub tree_sha256: String,
    pub kex: ModeState,
    pub auth: ModeState,
    /// Files with classical authentication findings and no authentication PQC marker in the same file.
    pub unmigrated_auth_files: Vec<String>,
    pub violations: Vec<String>,
    pub compliant: bool,
    pub exit_code: i32,
    pub limits: &'static str,
}

fn state(c: usize, p: usize) -> &'static str {
    match (c > 0, p > 0) {
        (false, false) => "none",
        (true, false) => "classical",
        (true, true) => "mixed",
        (false, true) => "pqc",
    }
}

pub fn assess(root: &Path, inv: &Inventory, m: &Matrix, rules: &RuleSet) -> Result<Assessment, String> {
    let mut classical = BTreeMap::from([("kex", 0usize), ("auth", 0usize)]);
    for f in &inv.findings {
        if let Some(modes) = m.rule_modes.get(&f.rule) {
            for md in modes {
                *classical.get_mut(md.as_str()).unwrap() += 1;
            }
        }
    }
    let rx: Vec<Regex> = m.markers.iter().map(|(_, r)| r.clone()).collect();
    let (hits, unreadable) = grep(root, rules, &rx);
    if !unreadable.is_empty() {
        return Err(format!("{} path(s) could not be read, refusing to assess", unreadable.len()));
    }
    let mut pqc: BTreeMap<&str, Vec<LineRef>> = BTreeMap::from([("kex", vec![]), ("auth", vec![])]);
    for ((mode, _), h) in m.markers.iter().zip(hits) {
        pqc.get_mut(mode.as_str()).unwrap().extend(h);
    }
    let mk = |mode: &str| {
        let p = &pqc[mode];
        ModeState {
            classical_sites: classical[mode],
            pqc_sites: p.len(),
            state: state(classical[mode], p.len()),
            pqc_examples: p.iter().take(5).cloned().collect(),
        }
    };
    let (kex, auth) = (mk("kex"), mk("auth"));
    // Pair per file: a PQC signature marker elsewhere in the tree does not migrate this file's authentication.
    let auth_pq_files: BTreeSet<&str> = pqc["auth"].iter().map(|l| l.file.as_str()).collect();
    let unmigrated: Vec<String> = inv
        .findings
        .iter()
        .filter(|f| m.rule_modes.get(&f.rule).is_some_and(|ms| ms.iter().any(|x| x == "auth")))
        .map(|f| f.file.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter(|f| !auth_pq_files.contains(f.as_str()))
        .collect();
    let mut violations = Vec::new();
    if kex.pqc_sites > 0 && !unmigrated.is_empty() {
        violations.push(format!(
            "KEX_NOT_AUTH: key establishment shows post-quantum use but {} file(s) still authenticate classically \
             only; hybrid/PQC key exchange is not a migration of certificates, signatures, tokens or artifacts",
            unmigrated.len()
        ));
    }
    let compliant = violations.is_empty();
    Ok(Assessment {
        tool: "aegis-core",
        check: "assess",
        matrix_sha256: m.sha256.clone(),
        rules_sha256: inv.rules_sha256.clone(),
        tree_sha256: inv.tree_sha256.clone(),
        kex,
        auth,
        unmigrated_auth_files: unmigrated,
        violations,
        compliant,
        exit_code: if compliant { 0 } else { 1 },
        limits: "Static presence only, paired per file: a file counts as migrated when it also carries a PQC \
                 signature marker, which shows use, not that every path uses it. No lexer: a marker in a comment of \
                 the same file counts. Line-pass rules only (no kex_usage reclassification). Negotiated modes need \
                 aegis-probe.",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn setup() -> (RuleSet, Matrix) {
        let r = RuleSet::embedded().unwrap();
        let m = Matrix::embedded(&r).unwrap();
        (r, m)
    }

    fn errs(m: &Matrix, profile: &str, from: &str, to: &str, purpose: &str, ctx: Option<&str>) -> Vec<String> {
        let cl = Claim { from: from.into(), to: to.into(), purpose: purpose.into(), context: ctx.map(Into::into) };
        claim_errors(&cl, m, &m.profiles[profile]).into_iter().map(|e| e.split(':').next().unwrap().to_string()).collect()
    }

    #[test]
    fn kex_and_auth_never_substitute() {
        let (_, m) = setup();
        // Hybrid KEX presented as the migration of certificate/artifact authentication: hard failure.
        assert_eq!(errs(&m, "fips", "ECDSA-P256", "X25519MLKEM768", "auth", None), vec!["E_KEX_NOT_AUTH"]);
        assert_eq!(errs(&m, "fips", "RSA-PKCS1", "ML-KEM-768", "auth", None), vec!["E_KEX_NOT_AUTH"]);
        assert_eq!(errs(&m, "fips", "X25519", "ML-DSA-65", "kex", None), vec!["E_AUTH_NOT_KEX"]);
        // Purpose must match the classical primitive's own mode, too.
        assert!(errs(&m, "fips", "X25519", "ML-DSA-65", "auth", None).contains(&"E_FROM_MODE".to_string()));
    }

    #[test]
    fn fips_profile_mapping() {
        let (_, m) = setup();
        assert!(errs(&m, "fips", "X25519", "X25519MLKEM768", "kex", None).is_empty());
        assert!(errs(&m, "fips", "ECDH-P256", "ML-KEM-768", "kex", None).is_empty());
        assert!(errs(&m, "fips", "Ed25519", "ML-DSA-65", "auth", None).is_empty());
        assert!(errs(&m, "fips", "RSA-PSS", "SLH-DSA-SHA2-192s", "auth", None).is_empty());
        assert_eq!(errs(&m, "fips", "ECDH-P256", "ML-KEM-512", "kex", None), vec!["E_CATEGORY"]);
        assert_eq!(errs(&m, "fips", "ECDH-P521", "ML-KEM-768", "kex", None), vec!["E_CATEGORY"]);
        assert_eq!(errs(&m, "fips", "X25519", "sntrup761x25519-sha512", "kex", None), vec!["E_CATEGORY", "E_NOT_STANDARD"]);
        assert_eq!(errs(&m, "fips", "Ed25519", "Ed448", "auth", None), vec!["E_TARGET_CLASSICAL"]);
        assert_eq!(errs(&m, "fips", "Ed25519", "LMS", "auth", None), vec!["E_FIRMWARE_ONLY"]);
        assert!(errs(&m, "fips", "Ed25519", "LMS", "auth", Some("firmware")).is_empty());
    }

    #[test]
    fn cnsa2_profile_mapping() {
        let (_, m) = setup();
        assert!(errs(&m, "cnsa2", "ECDH-P384", "ML-KEM-1024", "kex", None).is_empty());
        assert!(errs(&m, "cnsa2", "ECDSA-P384", "ML-DSA-87", "auth", None).is_empty());
        assert!(errs(&m, "cnsa2", "ECDSA-P384", "LMS", "auth", Some("firmware")).is_empty());
        assert_eq!(errs(&m, "cnsa2", "ECDSA-P384", "ML-DSA-65", "auth", None), vec!["E_CATEGORY", "E_NOT_CNSA2"]);
        // SLH-DSA is FIPS 205 but not named by CNSA 2.0 (ADR 0001 D2).
        assert_eq!(errs(&m, "cnsa2", "ECDSA-P384", "SLH-DSA-SHA2-256s", "auth", None), vec!["E_NOT_CNSA2"]);
        assert_eq!(errs(&m, "cnsa2", "ECDH-P384", "SecP384r1MLKEM1024", "kex", None), vec!["E_NOT_CNSA2", "E_HYBRID"]);
        assert_eq!(errs(&m, "cnsa2", "X25519", "X25519MLKEM768", "kex", None), vec!["E_CATEGORY", "E_NOT_CNSA2", "E_HYBRID"]);
    }

    #[test]
    fn every_classical_primitive_has_a_valid_fips_and_cnsa2_target_in_its_own_mode() {
        let (_, m) = setup();
        for c in &m.classical {
            for p in ["fips", "cnsa2"] {
                let ok = m.targets.iter().any(|t| {
                    let ctx = if t.firmware_only { None } else { Some("general") };
                    errs(&m, p, &c.id, &t.id, &c.mode, ctx).is_empty()
                });
                assert!(ok, "{} has no valid {p} target", c.id);
            }
        }
    }

    #[test]
    fn claims_file_is_strict() {
        let (_, m) = setup();
        assert!(load_claims(r#"{"schema":"aegis-claims/v1","profile":"nope","claims":[]}"#, &m).is_err());
        assert!(load_claims(r#"{"schema":"aegis-claims/v1","profile":"fips","claims":[]}"#, &m).is_err());
        assert!(load_claims(
            r#"{"schema":"aegis-claims/v1","profile":"fips","claims":[{"from":"X25519","to":"ML-KEM-768","purpose":"transport"}]}"#,
            &m
        )
        .is_err());
    }

    fn tree(files: &[(&str, &str)]) -> std::path::PathBuf {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let d = std::env::temp_dir().join(format!("aegis_matrix_{n}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        for (p, t) in files {
            let f = d.join(p);
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(f, t).unwrap();
        }
        d
    }

    #[test]
    fn assess_fails_hybrid_kex_with_classical_auth() {
        let (r, m) = setup();
        let d = tree(&[
            ("tls.go", "cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}\n"),
            ("sign.go", "sig := ed25519.Sign(priv, artifact)\n"),
        ]);
        let inv = aegis_detect::scan(&d, &r).unwrap();
        let a = assess(&d, &inv, &m, &r).unwrap();
        assert_eq!((a.kex.state, a.auth.state), ("pqc", "classical"));
        assert!(!a.compliant && a.violations[0].starts_with("KEX_NOT_AUTH"));
        let d2 = tree(&[
            ("tls.go", "cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}\n"),
            ("sign.go", "sig := ed25519.Sign(priv, artifact) // hybrid with mldsa.Sign\n"),
        ]);
        let inv = aegis_detect::scan(&d2, &r).unwrap();
        let a = assess(&d2, &inv, &m, &r).unwrap();
        assert_eq!(a.auth.state, "mixed");
        assert!(a.compliant, "same-file marker counts (documented limit: no lexer)");
        // A PQC signature marker in ANOTHER file does not migrate sign.go.
        let d3 = tree(&[
            ("tls.go", "cfg.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}\n"),
            ("sign.go", "sig := ed25519.Sign(priv, artifact)\n"),
            ("README.go", "// TODO: move to ML-DSA\n"),
        ]);
        let inv = aegis_detect::scan(&d3, &r).unwrap();
        let a = assess(&d3, &inv, &m, &r).unwrap();
        assert!(!a.compliant);
        assert_eq!(a.unmigrated_auth_files, vec!["sign.go".to_string()]);
    }

    #[test]
    fn stateful_hash_markers_are_case_sensitive() {
        let (r, m) = setup();
        let d = tree(&[("a.py", "lms = load_learning_management_system()\n"), ("b.py", "sig = LMS.sign(m)\n")]);
        let inv = aegis_detect::scan(&d, &r).unwrap();
        let a = assess(&d, &inv, &m, &r).unwrap();
        assert_eq!(a.auth.pqc_sites, 1);
        assert_eq!(a.auth.pqc_examples[0].file, "b.py");
    }
}
