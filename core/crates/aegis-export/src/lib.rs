//! CycloneDX 1.6 CBOM and SARIF 2.1.0 exports of an `aegis-core scan` inventory (ADR 0001 Phase 4).
//!
//! Pure functions of the inventory and the embedded rule table: no clock, no random serial number, no absolute
//! paths, sorted keys (serde_json's map is a BTreeMap) and sorted arrays, so the same tree gives byte-identical
//! output. The vendored schemas in `core/schemas/` are checked by tests, not at run time.

pub mod dsse;

use aegis_detect::{Finding, Inventory, RuleSet};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub const SARIF_SCHEMA: &str = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";
pub const CDX_SCHEMA: &str = "http://cyclonedx.org/schema/bom-1.6.schema.json";
const INFO_URI: &str = "https://github.com/exocognosis/aegis-pqc";

/// CycloneDX `cryptoProperties` per rule. Explicit, not inferred from the category text. A rule whose detection
/// covers several primitives (RSA for signing and encryption; ECDSA/ECDH; DSA/DH) is `other`: claiming one would be
/// wrong for half of its findings. The category stays available as `aegis:category`.
fn crypto_properties(rule: &str) -> Value {
    let alg = |primitive: &str| json!({"assetType": "algorithm", "algorithmProperties": {"primitive": primitive}});
    match rule {
        "ED25519" | "JWT_CLASSICAL" => alg("signature"),
        "ECDH_X25519" => alg("key-agree"),
        "SHA1_MD5" => alg("hash"),
        "AES_WEAK_ECB" => alg("block-cipher"),
        "TLS_CLASSICAL" => json!({"assetType": "protocol", "protocolProperties": {"type": "tls"}}),
        "X509" => json!({"assetType": "certificate"}),
        _ => alg("other"),
    }
}

fn prop(name: &str, value: impl Into<String>) -> Value {
    json!({"name": name, "value": value.into()})
}

/// Stable per-finding identity for SARIF `partialFingerprints`: SHA-256 over rule, file and the trimmed matched line,
/// plus the ordinal among identical (rule, file, line text) triples, so it survives line shifts. Not the Python
/// plane's `aegisFindingId/v1` (that one also hashes the enclosing symbol, which the Core does not extract).
pub fn finding_fingerprint(f: &Finding, ordinal: usize) -> String {
    let mut h = Sha256::new();
    for part in [f.rule.as_str(), f.file.as_str(), f.snippet.trim(), &ordinal.to_string()] {
        h.update(part.as_bytes());
        h.update([0u8]);
    }
    h.finalize()[..16].iter().map(|b| format!("{b:02x}")).collect()
}

fn ordinals(inv: &Inventory) -> Vec<usize> {
    let mut seen: BTreeMap<(&str, &str, &str), usize> = BTreeMap::new();
    inv.findings.iter().map(|f| {
        let n = seen.entry((&f.rule, &f.file, f.snippet.trim())).or_insert(0);
        *n += 1;
        *n - 1
    }).collect()
}

pub fn cbom(inv: &Inventory, rs: &RuleSet) -> Value {
    let mut groups: BTreeMap<&str, Vec<&Finding>> = BTreeMap::new();
    for f in &inv.findings {
        groups.entry(f.rule.as_str()).or_default().push(f);
    }
    let mut components = Vec::new();
    for (rule, fs) in &groups {
        let Some((def, _)) = rs.rules.iter().find(|(d, _)| d.id == *rule) else { continue };
        let mut occ: Vec<(&str, usize)> = fs.iter().map(|f| (f.file.as_str(), f.line)).collect();
        occ.sort();
        occ.dedup();
        let hndl = fs.iter().any(|f| f.harvest_now_decrypt_later);
        let tnfl = fs.iter().any(|f| f.trust_now_forge_later);
        let long = fs.iter().any(|f| f.tnfl_horizon == "long-lived");
        let axes: Vec<&str> = [("HNDL", hndl), (if long { "TNFL-long-lived" } else { "TNFL" }, tnfl)]
            .into_iter().filter(|(_, on)| *on).map(|(a, _)| a).collect();
        components.push(json!({
            "type": "cryptographic-asset",
            "bom-ref": format!("aegis-rule:{rule}"),
            "name": def.algorithm,
            "cryptoProperties": crypto_properties(rule),
            "evidence": {"occurrences": occ.iter().map(|(file, line)| json!({"location": file, "line": line}))
                .collect::<Vec<_>>()},
            "properties": [
                prop("aegis:category", def.category.clone()),
                prop("aegis:replacement", def.replacement.clone()),
                prop("aegis:risk-axes", if axes.is_empty() { "none".to_string() } else { axes.join(",") }),
                prop("aegis:rule", *rule),
                prop("aegis:severity", def.severity.to_string()),
                prop("aegis:standard", def.standard.clone()),
                prop("aegis:status", "classical - migration required"),
            ],
        }));
    }
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "tools": {"components": [{"type": "application", "name": "aegis-core", "version": inv.version}]},
            "properties": [
                prop("aegis:findings_sha256", inv.findings_sha256.clone()),
                prop("aegis:rules_sha256", inv.rules_sha256.clone()),
                prop("aegis:tree_sha256", inv.tree_sha256.clone()),
            ],
        },
        "components": components,
    })
}

fn level(sev: u8) -> &'static str {
    if sev >= 8 { "error" } else { "warning" }
}

pub fn sarif(inv: &Inventory, rs: &RuleSet) -> Value {
    let rules: Vec<Value> = rs.rules.iter().map(|(d, _)| json!({
        "id": d.id,
        "shortDescription": {"text": format!("Quantum-vulnerable or weak cryptography: {} ({})", d.algorithm, d.category)},
        "help": {"text": format!("Replacement: {} ({}).", d.replacement, d.standard)},
        "defaultConfiguration": {"level": level(d.severity)},
        "properties": {"tags": ["security", "cryptography", "post-quantum", d.category.as_str()],
                       "security-severity": format!("{:.1}", d.severity.min(10))},
    })).collect();
    let index: BTreeMap<&str, usize> = rs.rules.iter().enumerate().map(|(i, (d, _))| (d.id.as_str(), i)).collect();
    let ords = ordinals(inv);
    let results: Vec<Value> = inv.findings.iter().zip(ords).map(|(f, n)| {
        let mut r = Map::new();
        r.insert("ruleId".into(), json!(f.rule));
        if let Some(i) = index.get(f.rule.as_str()) {
            r.insert("ruleIndex".into(), json!(i));
        }
        r.insert("level".into(), json!(level(f.severity)));
        r.insert("message".into(), json!({"text": format!("{}: migrate to {} ({}).", f.algorithm, f.replacement, f.standard)}));
        r.insert("locations".into(), json!([{"physicalLocation": {
            "artifactLocation": {"uri": f.file, "uriBaseId": "%SRCROOT%"},
            "region": {"startLine": f.line.max(1)}}}]));
        r.insert("partialFingerprints".into(), json!({"aegisCoreFindingId/v1": finding_fingerprint(f, n)}));
        r.insert("properties".into(), json!({
            "harvest_now_decrypt_later": f.harvest_now_decrypt_later,
            "trust_now_forge_later": f.trust_now_forge_later,
            "tnfl_horizon": f.tnfl_horizon, "replacement": f.replacement, "standard": f.standard}));
        Value::Object(r)
    }).collect();
    json!({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "aegis-core", "version": inv.version, "informationUri": INFO_URI, "rules": rules}},
            "columnKind": "utf16CodeUnits",
            "originalUriBaseIds": {"%SRCROOT%": {"description": {"text": "The scanned directory (paths are relative)."}}},
            "properties": {"rules_sha256": inv.rules_sha256, "tree_sha256": inv.tree_sha256,
                           "findings_sha256": inv.findings_sha256},
            "results": results,
        }],
    })
}
