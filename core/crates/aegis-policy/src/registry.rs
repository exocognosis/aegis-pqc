//! AlgorithmRegistry (ADR 0001 Phase 3): versioned algorithm parameters, provider bindings and code tokens.
//! Every id is a mode-matrix id; the matrix stays the single source of modes, categories and profile flags.

use crate::matrix::Matrix;
use aegis_detect::sha256_hex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const REGISTRY_JSON: &str = include_str!("../../../registry/algorithms.v1.json");
pub const REGISTRY_SCHEMA: &str = "aegis-registry/v1";

#[derive(Deserialize, Serialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Algorithm {
    pub id: String,
    #[serde(default)]
    pub params: Option<BTreeMap<String, u32>>,
    #[serde(default)]
    pub oid: Option<String>,
    #[serde(default)]
    pub components: Option<Vec<String>>,
    pub bindings: BTreeMap<String, String>,
    pub code_tokens: Vec<String>,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Deserialize, Serialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct ProviderClass {
    /// Which registry binding the class uses: "openssl", "operator" (named in the manifest), "none" or "any".
    pub binding: String,
    pub evidence: Vec<String>,
    pub note: String,
}

#[derive(Deserialize, Serialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
struct RegistryFile {
    schema: String,
    version: u32,
    note: String,
    algorithms: Vec<Algorithm>,
    provider_classes: BTreeMap<String, ProviderClass>,
}

#[derive(Clone, Debug, Serialize)]
pub struct Registry {
    pub version: u32,
    pub algorithms: Vec<Algorithm>,
    pub provider_classes: BTreeMap<String, ProviderClass>,
    pub sha256: String,
}

const KEM_PARAMS: [&str; 4] = ["ct", "dk", "ek", "ss"];
const SIG_PARAMS: [&str; 3] = ["pk", "sig", "sk"];
pub const PROVIDER_CLASSES: [&str; 4] = ["openssl-fips", "pkcs11", "software-unvalidated", "tpm2"];

impl Registry {
    pub fn embedded(m: &Matrix) -> Result<Registry, String> {
        Registry::from_json(REGISTRY_JSON, m)
    }

    pub fn from_json(text: &str, m: &Matrix) -> Result<Registry, String> {
        let f: RegistryFile = serde_json::from_str(text).map_err(|e| format!("registry: {e}"))?;
        if f.schema != REGISTRY_SCHEMA {
            return Err(format!("registry: schema {} != {REGISTRY_SCHEMA}", f.schema));
        }
        let mut seen = BTreeSet::new();
        for a in &f.algorithms {
            if !seen.insert(a.id.as_str()) {
                return Err(format!("registry: duplicate id {}", a.id));
            }
            let mode = matrix_mode(m, &a.id).ok_or(format!("registry: {} is not a mode-matrix id", a.id))?;
            if a.code_tokens.is_empty() {
                return Err(format!("registry: {} has no code tokens", a.id));
            }
            let family = |p: &str| a.id.starts_with(p);
            let need: &[&str] = if family("ML-KEM-") { &KEM_PARAMS } else if family("ML-DSA-") || family("SLH-DSA-") {
                &SIG_PARAMS } else { &[] };
            let have: Vec<&str> = a.params.iter().flat_map(|p| p.keys().map(String::as_str)).collect();
            if !need.is_empty() && have != need {
                return Err(format!("registry: {} ({mode}) needs params {need:?}, has {have:?}", a.id));
            }
            for k in a.bindings.keys() {
                if k != "openssl" && k != "pqcrypto" {
                    return Err(format!("registry: {} has unknown binding kind {k}", a.id));
                }
            }
        }
        for a in &f.algorithms {
            for c in a.components.iter().flatten() {
                if !seen.contains(c.as_str()) {
                    return Err(format!("registry: {} component {c} is not a registry id", a.id));
                }
            }
        }
        for t in &m.targets {
            if !seen.contains(t.id.as_str()) {
                return Err(format!("registry: matrix target {} is missing", t.id));
            }
        }
        let classes: Vec<&str> = f.provider_classes.keys().map(String::as_str).collect();
        if classes != PROVIDER_CLASSES {
            return Err(format!("registry: provider classes must be exactly {PROVIDER_CLASSES:?}, got {classes:?}"));
        }
        Ok(Registry { version: f.version, algorithms: f.algorithms, provider_classes: f.provider_classes,
                      sha256: sha256_hex(text.as_bytes()) })
    }

    pub fn get(&self, id: &str) -> Option<&Algorithm> {
        self.algorithms.iter().find(|a| a.id == id)
    }

    pub fn param(&self, id: &str, key: &str) -> Option<u32> {
        self.get(id)?.params.as_ref()?.get(key).copied()
    }
}

/// The matrix mode of an id ("kex"/"auth"), from targets or classical entries.
pub fn matrix_mode<'a>(m: &'a Matrix, id: &str) -> Option<&'a str> {
    m.targets.iter().find(|t| t.id == id).map(|t| t.mode.as_str())
        .or_else(|| m.classical.iter().find(|c| c.id == id).map(|c| c.mode.as_str()))
}

pub fn is_classical(m: &Matrix, id: &str) -> bool {
    m.classical.iter().any(|c| c.id == id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aegis_detect::RuleSet;

    fn m() -> Matrix {
        Matrix::embedded(&RuleSet::embedded().unwrap()).unwrap()
    }

    #[test]
    fn embedded_registry_matches_matrix() {
        let m = m();
        let r = Registry::embedded(&m).unwrap();
        assert_eq!(r.param("ML-KEM-768", "ek"), Some(1184));
        assert_eq!(r.param("ML-DSA-65", "sig"), Some(3309));
        assert_eq!(r.param("ML-DSA-87", "sig"), Some(4627));
        for t in &m.targets {
            assert!(r.get(&t.id).is_some(), "{}", t.id);
        }
    }

    #[test]
    fn registry_rejects_drift() {
        let m = m();
        let bad_id = REGISTRY_JSON.replacen("\"id\": \"ML-DSA-44\"", "\"id\": \"ML-DSA-45\"", 1);
        assert!(Registry::from_json(&bad_id, &m).unwrap_err().contains("not a mode-matrix id"));
        let missing = REGISTRY_JSON.replacen("\"sig\": 2420", "\"sigx\": 2420", 1);
        assert!(Registry::from_json(&missing, &m).unwrap_err().contains("needs params"));
        let comp = REGISTRY_JSON.replacen("[\"Ed25519\", \"ML-DSA-65\"]", "[\"Ed25519\", \"ML-DSA-66\"]", 1);
        assert!(Registry::from_json(&comp, &m).unwrap_err().contains("component"));
    }
}
