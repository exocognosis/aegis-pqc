//! Provider attestation (ADR 0001 Phase 3): checks an operator's provider manifest against the registry.
//!
//! The Core checks CONFIGURATION only. It never loads a module, never opens a device and never runs a command:
//! OpenSSL is checked from its config file (or from `openssl list -providers` output the operator captured),
//! a PKCS#11 module by its pinned SHA-256, and a CMVP certificate is a string the operator asserts. Reports keep
//! three facts apart: provider loaded (observed from evidence), module validation (operator-asserted), and
//! algorithm inside the asserted boundary (operator-asserted). Nothing here is, or claims to be, a validation.

use crate::registry::Registry;
use aegis_detect::sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub const PROVIDERS_SCHEMA: &str = "aegis-providers/v1";

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub kind: String,
    pub path: String,
    #[serde(default)]
    pub sha256: Option<String>,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Module {
    pub name: String,
    pub class: String,
    #[serde(default)]
    pub evidence: Vec<Evidence>,
    /// Operator-asserted CMVP certificate for this module build. Never verified by the Core.
    #[serde(default)]
    pub cmvp_certificate: Option<String>,
    /// Operator-asserted: registry ids inside that certificate's approved boundary.
    #[serde(default)]
    pub asserted_algorithms: Vec<String>,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub algorithm: String,
    pub module: String,
    /// PKCS#11 only: the mechanism name from the module vendor's documentation.
    #[serde(default)]
    pub mechanism: Option<String>,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub schema: String,
    pub modules: Vec<Module>,
    pub bindings: Vec<Binding>,
}

#[derive(Serialize, Debug)]
pub struct BindingReport {
    pub algorithm: String,
    pub module: String,
    pub class: String,
    pub provider_name: Option<String>,
    pub provider_loaded: String,
    pub module_validation: String,
    pub algorithm_in_boundary: String,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
}

#[derive(Serialize, Debug)]
pub struct ProvidersReport {
    pub schema: &'static str,
    pub deployment: String,
    pub manifest_sha256: String,
    pub registry_sha256: String,
    pub bindings: Vec<BindingReport>,
    pub compliant: bool,
    pub statement: &'static str,
}

const STATEMENT: &str = "aegis-core checks provider configuration only. It does not test or certify cryptographic \
modules; every CMVP certificate and approved-boundary entry in this report is operator-asserted and must be checked \
against the NIST CMVP listing for the exact module build deployed.";

/// OpenSSL config facts that matter for FIPS: is a provider section named `fips` activated, and do the default
/// properties require `fips=yes` (otherwise the default provider still serves algorithms).
#[derive(Debug, PartialEq, Serialize)]
pub struct OpensslCnf {
    pub fips_activated: bool,
    pub fips_default_property: bool,
}

type Sections = BTreeMap<String, BTreeMap<String, String>>;

fn parse_cnf(path: &Path, depth: usize, out: &mut Sections, cur: &mut String) -> Result<(), String> {
    if depth > 8 {
        return Err(format!("{}: .include nesting deeper than 8", path.display()));
    }
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix(".include") {
            let inc = rest.trim_start_matches(['=', ' ', '\t']).trim();
            let p = PathBuf::from(inc);
            let p = if p.is_absolute() { p } else { path.parent().unwrap_or(Path::new(".")).join(p) };
            if p.is_dir() {
                return Err(format!("{}: .include of a directory is not supported", p.display()));
            }
            parse_cnf(&p, depth + 1, out, cur)?;
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            *cur = line[1..line.len() - 1].trim().to_string();
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            out.entry(cur.clone()).or_default().insert(k.trim().to_string(), v.trim().to_string());
        }
    }
    Ok(())
}

/// Static read of an OpenSSL 3 config: openssl_conf -> init section -> providers / alg_section.
pub fn openssl_cnf(path: &Path) -> Result<OpensslCnf, String> {
    let mut s = Sections::new();
    parse_cnf(path, 0, &mut s, &mut String::new())?;
    let get = |sec: &str, k: &str| s.get(sec).and_then(|m| m.get(k)).cloned();
    let Some(init) = get("", "openssl_conf") else {
        return Ok(OpensslCnf { fips_activated: false, fips_default_property: false });
    };
    let fips_activated = get(&init, "providers")
        .and_then(|ps| get(&ps, "fips"))
        .and_then(|fs| get(&fs, "activate"))
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("yes") || v.eq_ignore_ascii_case("true"));
    let fips_default_property = get(&init, "alg_section")
        .and_then(|a| get(&a, "default_properties"))
        // `?fips=yes` is only a preference (the default provider may still serve): it does not count.
        .is_some_and(|v| v.split(',').any(|p| p.trim() == "fips=yes"));
    Ok(OpensslCnf { fips_activated, fips_default_property })
}

/// Captured `openssl list -providers` output: is a provider named `fips` listed with `status: active`?
pub fn list_providers_has_active_fips(text: &str) -> bool {
    let mut in_fips = false;
    for l in text.lines() {
        let indent = l.len() - l.trim_start().len();
        let t = l.trim();
        if indent == 2 && !t.contains(':') {
            in_fips = t == "fips";
        } else if in_fips && t == "status: active" {
            return true;
        }
    }
    false
}

pub fn check(manifest_path: &Path, deployment: &str, reg: &Registry) -> Result<ProvidersReport, String> {
    if deployment != "production" && deployment != "development" {
        return Err(format!("deployment must be production or development, not {deployment}"));
    }
    let text = std::fs::read(manifest_path).map_err(|e| format!("{}: {e}", manifest_path.display()))?;
    let man: Manifest = serde_json::from_slice(&text).map_err(|e| format!("{}: {e}", manifest_path.display()))?;
    if man.schema != PROVIDERS_SCHEMA {
        return Err(format!("schema {} != {PROVIDERS_SCHEMA}", man.schema));
    }
    let base = manifest_path.parent().unwrap_or(Path::new("."));
    let mut names = BTreeSet::new();
    for md in &man.modules {
        if !names.insert(md.name.as_str()) {
            return Err(format!("duplicate module {}", md.name));
        }
        if !reg.provider_classes.contains_key(&md.class) {
            return Err(format!("module {}: unknown provider class {}", md.name, md.class));
        }
        for a in &md.asserted_algorithms {
            if reg.get(a).is_none() {
                return Err(format!("module {}: asserted algorithm {a} is not a registry id", md.name));
            }
        }
        for e in &md.evidence {
            if !reg.provider_classes[&md.class].evidence.contains(&e.kind) {
                return Err(format!("module {}: evidence kind {} does not apply to {}", md.name, e.kind, md.class));
            }
        }
    }
    if man.bindings.is_empty() {
        return Err("manifest binds no algorithm".into());
    }
    let prod = deployment == "production";
    let mut out = Vec::new();
    for b in &man.bindings {
        let alg = reg.get(&b.algorithm).ok_or(format!("binding: {} is not a registry id", b.algorithm))?;
        let md = man.modules.iter().find(|m| m.name == b.module)
            .ok_or(format!("binding {}: unknown module {}", b.algorithm, b.module))?;
        let (mut errors, mut warnings) = (Vec::new(), Vec::new());
        let mut loaded = "not checked (no evidence supplied)".to_string();
        let provider_name = match md.class.as_str() {
            "openssl-fips" => alg.bindings.get("openssl").cloned(),
            "pkcs11" => b.mechanism.clone().filter(|s| !s.trim().is_empty()),
            "software-unvalidated" => Some(alg.bindings.get("pqcrypto").or(alg.bindings.get("openssl"))
                .cloned().unwrap_or_else(|| "(operator library)".into())),
            _ => None,
        };
        if provider_name.is_none() {
            errors.push(match md.class.as_str() {
                "tpm2" => format!("E_NO_BINDING: registry v{} records no TPM 2.0 identifier for {}", reg.version, alg.id),
                "pkcs11" => format!("E_NO_BINDING: PKCS#11 binding for {} names no mechanism", alg.id),
                _ => format!("E_NO_BINDING: {} has no OpenSSL name in the registry", alg.id),
            });
        }
        for e in &md.evidence {
            let p = base.join(&e.path);
            match e.kind.as_str() {
                "openssl-cnf" => match openssl_cnf(&p) {
                    Ok(c) => {
                        loaded = format!("{} (static read of {})",
                            if c.fips_activated { "fips provider activated" } else { "fips provider NOT activated" }, e.path);
                        if !c.fips_activated {
                            errors.push(format!("E_FIPS_NOT_ACTIVATED: {} activates no fips provider", e.path));
                        } else if !c.fips_default_property {
                            let msg = format!("E_FIPS_NOT_DEFAULT: {} lacks default_properties = fips=yes, so the default provider can still serve {}", e.path, alg.id);
                            if prod { errors.push(msg) } else { warnings.push(msg) }
                        }
                    }
                    Err(err) => errors.push(format!("E_EVIDENCE_UNREADABLE: {err}")),
                },
                "openssl-list-providers" => match std::fs::read_to_string(&p) {
                    Ok(t) if list_providers_has_active_fips(&t) => {
                        if loaded.starts_with("not checked") {
                            loaded = format!("fips provider active (captured output {})", e.path);
                        }
                    }
                    Ok(_) => errors.push(format!("E_FIPS_NOT_ACTIVATED: {} lists no active fips provider", e.path)),
                    Err(err) => errors.push(format!("E_EVIDENCE_UNREADABLE: {}: {err}", e.path)),
                },
                "pkcs11-module" => match (std::fs::read(&p), &e.sha256) {
                    (Ok(bytes), Some(want)) if sha256_hex(&bytes) == want.to_lowercase() => {
                        loaded = format!("module file present, SHA-256 matches the pin ({})", e.path);
                    }
                    (Ok(_), Some(_)) => errors.push(format!("E_MODULE_MISMATCH: {} does not match its pinned SHA-256", e.path)),
                    (Ok(_), None) => errors.push(format!("E_MODULE_UNPINNED: {} has no sha256 pin", e.path)),
                    (Err(err), _) => errors.push(format!("E_MODULE_MISSING: {}: {err}", e.path)),
                },
                k => return Err(format!("unknown evidence kind {k}")),
            }
        }
        let validated_class = md.class == "openssl-fips" || md.class == "pkcs11" || md.class == "tpm2";
        let module_validation = match (&md.cmvp_certificate, validated_class) {
            (_, false) => "none: software-unvalidated".to_string(),
            (Some(c), true) => format!("operator-asserted: CMVP certificate {c} (not checked by aegis-core)"),
            (None, true) => "not asserted".to_string(),
        };
        let in_boundary = if md.asserted_algorithms.contains(&alg.id) {
            "operator-asserted".to_string()
        } else {
            "not asserted".to_string()
        };
        if md.class == "software-unvalidated" {
            let msg = format!("E_UNVALIDATED: {} runs in software-unvalidated module {}", alg.id, md.name);
            if prod { errors.push(msg) } else { warnings.push(msg) }
        } else if prod {
            if md.cmvp_certificate.is_none() {
                errors.push(format!("E_NO_CMVP_ASSERTION: module {} has no operator-asserted CMVP certificate", md.name));
            }
            if in_boundary != "operator-asserted" {
                errors.push(format!("E_OUTSIDE_ASSERTED_BOUNDARY: {} is not in module {}'s asserted algorithms", alg.id, md.name));
            }
            if md.evidence.is_empty() {
                errors.push(format!("E_NO_EVIDENCE: module {} supplies no configuration evidence", md.name));
            } else if md.class == "openssl-fips" && !md.evidence.iter().any(|e| e.kind == "openssl-cnf") {
                // A captured provider list shows fips is active, not that the default provider is excluded.
                errors.push(format!("E_NO_CNF_EVIDENCE: module {} needs openssl-cnf evidence in production \
                    (only the config shows whether default_properties require fips=yes)", md.name));
            }
        }
        out.push(BindingReport { algorithm: alg.id.clone(), module: md.name.clone(), class: md.class.clone(),
            provider_name, provider_loaded: loaded, module_validation, algorithm_in_boundary: in_boundary, errors,
            warnings });
    }
    let compliant = out.iter().all(|b| b.errors.is_empty());
    Ok(ProvidersReport { schema: "aegis-providers-report/v1", deployment: deployment.into(),
        manifest_sha256: sha256_hex(&text), registry_sha256: reg.sha256.clone(), bindings: out, compliant,
        statement: STATEMENT })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let d = std::env::temp_dir().join(format!("aegis-prov-{}-{name}-{}", std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::SeqCst)));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn openssl_cnf_chain_and_include() {
        let d = tmp("cnf");
        std::fs::write(d.join("fipsmodule.cnf"), "[fips_sect]\nactivate = 1\nmodule-mac = 00\n").unwrap();
        std::fs::write(d.join("a.cnf"), "openssl_conf = openssl_init\n.include fipsmodule.cnf\n[openssl_init]\n\
            providers = prov\nalg_section = algs\n[prov]\nfips = fips_sect\nbase = base_sect\n[base_sect]\nactivate = 1\n\
            [algs]\ndefault_properties = fips=yes\n").unwrap();
        assert_eq!(openssl_cnf(&d.join("a.cnf")).unwrap(), OpensslCnf { fips_activated: true, fips_default_property: true });
        std::fs::write(d.join("b.cnf"), "openssl_conf = openssl_init\n.include fipsmodule.cnf\n[openssl_init]\n\
            providers = prov\n[prov]\nfips = fips_sect\n").unwrap();
        assert_eq!(openssl_cnf(&d.join("b.cnf")).unwrap(), OpensslCnf { fips_activated: true, fips_default_property: false });
        std::fs::write(d.join("q.cnf"), "openssl_conf = openssl_init\n.include fipsmodule.cnf\n[openssl_init]\n\
            providers = prov\nalg_section = algs\n[prov]\nfips = fips_sect\n[algs]\ndefault_properties = ?fips=yes\n").unwrap();
        assert!(!openssl_cnf(&d.join("q.cnf")).unwrap().fips_default_property, "?fips=yes is a preference only");
        std::fs::write(d.join("c.cnf"), "# no openssl_conf\n[x]\nactivate = 1\n").unwrap();
        assert!(!openssl_cnf(&d.join("c.cnf")).unwrap().fips_activated);
        std::fs::write(d.join("d.cnf"), ".include missing.cnf\n").unwrap();
        assert!(openssl_cnf(&d.join("d.cnf")).is_err());
    }

    #[test]
    fn list_providers_parse() {
        let on = "Providers:\n  default\n    name: OpenSSL Default Provider\n    status: active\n  fips\n    name: OpenSSL FIPS Provider\n    version: 3.1.2\n    status: active\n";
        assert!(list_providers_has_active_fips(on));
        let off = "Providers:\n  default\n    name: OpenSSL Default Provider\n    status: active\n";
        assert!(!list_providers_has_active_fips(off));
    }
}
