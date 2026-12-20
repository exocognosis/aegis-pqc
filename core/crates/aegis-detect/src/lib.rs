//! aegis-detect: deterministic classical-cryptography discovery for the Aegis-PQC Core (ADR 0001).
//!
//! Phase 1 scope is the line pass: every code file is read in a fixed (byte-sorted) order, decoded and split into
//! lines exactly as the Python reference does (`errors="ignore"`, `str.splitlines`), and each line gets the first rule
//! in table order whose pattern matches. The rule table is `core/rules/rules.json`, embedded at build time and hashed
//! into every output. The Python engine's lexer tiers, tree-sitter binding pass and confidence scoring are not ported
//! yet; the Python scanner stays the reference oracle for those (ADR 0001, decision D4).
//!
//! Same tree + same binary => same bytes out: no clocks, no environment, no absolute paths, no hash-map iteration.

use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

pub const RULES_JSON: &str = include_str!("../../../rules/rules.json");

#[derive(Deserialize, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct RuleDef {
    pub id: String,
    pub pattern: String,
    pub algorithm: String,
    pub category: String,
    pub severity: u8,
    pub hndl: bool,
    pub tnfl: bool,
    pub replacement: String,
    pub standard: String,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct RulesFile {
    schema: String,
    #[allow(dead_code)]
    note: String,
    rules: Vec<RuleDef>,
    tnfl_long_lived: Vec<String>,
    languages: BTreeMap<String, String>,
    skip_dirs: Vec<String>,
    max_line_chars: usize,
}

pub struct RuleSet {
    pub rules: Vec<(RuleDef, Regex)>,
    pub tnfl_long_lived: Vec<String>,
    pub languages: BTreeMap<String, String>,
    pub skip_dirs: Vec<String>,
    pub max_line_chars: usize,
    pub sha256: String,
}

impl RuleSet {
    pub fn embedded() -> Result<RuleSet, String> {
        RuleSet::from_json(RULES_JSON)
    }

    pub fn from_json(text: &str) -> Result<RuleSet, String> {
        let f: RulesFile = serde_json::from_str(text).map_err(|e| format!("rules: {e}"))?;
        if f.schema != "aegis-rules/v1" {
            return Err(format!("rules: unsupported schema {:?}", f.schema));
        }
        let mut rules = Vec::with_capacity(f.rules.len());
        for r in f.rules {
            let rx = Regex::new(&r.pattern).map_err(|e| format!("rules: {}: {e}", r.id))?;
            rules.push((r, rx));
        }
        Ok(RuleSet {
            rules,
            tnfl_long_lived: f.tnfl_long_lived,
            languages: f.languages,
            skip_dirs: f.skip_dirs,
            max_line_chars: f.max_line_chars,
            sha256: sha256_hex(text.as_bytes()),
        })
    }

    pub fn ids(&self) -> Vec<&str> {
        self.rules.iter().map(|(r, _)| r.id.as_str()).collect()
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub rule: String,
    pub file: String,
    pub line: usize,
    pub language: String,
    pub algorithm: String,
    pub category: String,
    pub severity: u8,
    pub harvest_now_decrypt_later: bool,
    pub trust_now_forge_later: bool,
    pub tnfl_horizon: String,
    pub replacement: String,
    pub standard: String,
    pub snippet: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct LineRef {
    pub file: String,
    pub line: usize,
}

#[derive(Serialize, Debug)]
pub struct Inventory {
    pub tool: &'static str,
    pub version: &'static str,
    pub pass: &'static str,
    pub root: &'static str,
    pub rules_sha256: String,
    pub tree_sha256: String,
    pub findings_sha256: String,
    pub files_scanned: usize,
    pub lines_scanned: usize,
    pub finding_count: usize,
    /// Paths (relative, '/'-joined; "." is the root) that could not be listed or read. Never silently compliant:
    /// `aegis-core check` refuses to evaluate an inventory with any entry here (exit 2).
    pub skipped_unreadable: Vec<String>,
    /// Lines over `max_line_chars`, not matched (parity with the Python reference). The policy decides.
    pub skipped_long_lines: Vec<LineRef>,
    pub by_rule: BTreeMap<String, usize>,
    pub findings: Vec<Finding>,
}

pub fn sha256_hex(b: &[u8]) -> String {
    let d = Sha256::digest(b);
    let mut s = String::with_capacity(64);
    for x in d.iter() {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

/// UTF-8 decode that drops invalid bytes, like Python `bytes.decode("utf-8", errors="ignore")`.
pub fn decode_ignore(mut b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len());
    loop {
        match std::str::from_utf8(b) {
            Ok(s) => {
                out.push_str(s);
                return out;
            }
            Err(e) => {
                let ok = e.valid_up_to();
                out.push_str(std::str::from_utf8(&b[..ok]).unwrap_or(""));
                let skip = e.error_len().unwrap_or(b.len() - ok);
                b = &b[ok + skip..];
            }
        }
    }
}

/// Python `str.splitlines()` (no keepends): the same boundary set, no trailing empty line.
pub fn splitlines(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut it = s.char_indices().peekable();
    while let Some((i, c)) = it.next() {
        let boundary = matches!(
            c,
            '\n' | '\r' | '\x0b' | '\x0c' | '\x1c' | '\x1d' | '\x1e' | '\u{85}' | '\u{2028}' | '\u{2029}'
        );
        if boundary {
            out.push(&s[start..i]);
            let mut end = i + c.len_utf8();
            if c == '\r' {
                if let Some(&(j, '\n')) = it.peek() {
                    it.next();
                    end = j + 1;
                }
            }
            start = end;
        }
    }
    if start < s.len() {
        out.push(&s[start..]);
    }
    out
}

/// Code files under `root`, relative '/'-joined paths, in byte order. Symlinked directories are not followed
/// (Python `os.walk` default); symlinked files are read through.
fn walk(root: &Path, rs: &RuleSet, unreadable: &mut Vec<String>) -> Vec<(String, std::path::PathBuf)> {
    let mut out = Vec::new();
    let mut stack = vec![(String::new(), root.to_path_buf())];
    while let Some((rel, dir)) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            unreadable.push(if rel.is_empty() { ".".into() } else { rel });
            continue;
        };
        let mut entries: Vec<_> = rd.filter_map(|e| e.ok()).collect();
        entries.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
        let mut subdirs = Vec::new();
        for e in entries {
            let name = e.file_name().to_string_lossy().into_owned();
            let p = e.path();
            let rel_child = if rel.is_empty() { name.clone() } else { format!("{rel}/{name}") };
            let Ok(lmeta) = fs::symlink_metadata(&p) else {
                unreadable.push(rel_child);
                continue;
            };
            if lmeta.is_dir() {
                if !rs.skip_dirs.iter().any(|d| d == &name) {
                    subdirs.push((rel_child, p));
                }
                continue;
            }
            if lmeta.file_type().is_symlink() && fs::metadata(&p).map(|m| m.is_dir()).unwrap_or(true) {
                continue;
            }
            let ext = match name.rfind('.') {
                Some(i) if i > 0 => name[i..].to_lowercase(),
                _ => continue,
            };
            if rs.languages.contains_key(&ext) {
                out.push((rel_child, p));
            }
        }
        for s in subdirs.into_iter().rev() {
            stack.push(s);
        }
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

pub fn scan(root: &Path, rs: &RuleSet) -> Result<Inventory, String> {
    if !root.is_dir() {
        return Err(format!("not a directory: {}", root.display()));
    }
    let mut findings = Vec::new();
    let (mut files, mut loc) = (0usize, 0usize);
    let mut tree = String::new();
    let (mut unreadable, mut long_lines) = (Vec::new(), Vec::new());
    for (rel, p) in walk(root, rs, &mut unreadable) {
        let Ok(bytes) = fs::read(&p) else {
            unreadable.push(rel);
            continue;
        };
        files += 1;
        tree.push_str(&format!("{rel}\0{}\n", sha256_hex(&bytes)));
        let text = decode_ignore(&bytes);
        let lines = splitlines(&text);
        loc += lines.len();
        let ext = &rel[rel.rfind('.').unwrap_or(0)..].to_lowercase();
        let language = rs.languages.get(ext.as_str()).cloned().unwrap_or_default();
        for (i, line) in lines.iter().enumerate() {
            if line.chars().count() > rs.max_line_chars {
                long_lines.push(LineRef { file: rel.clone(), line: i + 1 });
                continue;
            }
            let Some((r, _)) = rs.rules.iter().find(|(_, rx)| rx.is_match(line)) else { continue };
            let ctx = format!("{line} {rel}").to_lowercase();
            let long_lived = r.tnfl && rs.tnfl_long_lived.iter().any(|k| ctx.contains(k.as_str()));
            findings.push(Finding {
                rule: r.id.clone(),
                file: rel.clone(),
                line: i + 1,
                language: language.clone(),
                algorithm: r.algorithm.clone(),
                category: r.category.clone(),
                severity: r.severity,
                harvest_now_decrypt_later: r.hndl,
                trust_now_forge_later: r.tnfl,
                tnfl_horizon: if long_lived { "long-lived" } else if r.tnfl { "standard" } else { "n/a" }.into(),
                replacement: r.replacement.clone(),
                standard: r.standard.clone(),
                snippet: line.trim().chars().take(160).collect(),
            });
        }
    }
    findings.sort_by(|a, b| {
        b.severity.cmp(&a.severity).then(a.file.cmp(&b.file)).then(a.line.cmp(&b.line)).then(a.rule.cmp(&b.rule))
    });
    let mut by_rule = BTreeMap::new();
    for f in &findings {
        *by_rule.entry(f.rule.clone()).or_insert(0) += 1;
    }
    unreadable.sort();
    let canon = serde_json::to_vec(&findings).map_err(|e| e.to_string())?;
    Ok(Inventory {
        tool: "aegis-core",
        version: env!("CARGO_PKG_VERSION"),
        pass: "line",
        root: ".",
        rules_sha256: rs.sha256.clone(),
        tree_sha256: sha256_hex(tree.as_bytes()),
        findings_sha256: sha256_hex(&canon),
        files_scanned: files,
        lines_scanned: loc,
        finding_count: findings.len(),
        skipped_unreadable: unreadable,
        skipped_long_lines: long_lines,
        by_rule,
        findings,
    })
}

/// Lines under `root` (same walk, decoding and line splitting as `scan`) matching each pattern, per pattern.
/// Used for PQC-presence markers, which are not findings. Unreadable paths are returned, never skipped silently.
pub fn grep(root: &Path, rs: &RuleSet, patterns: &[Regex]) -> (Vec<Vec<LineRef>>, Vec<String>) {
    let mut hits = vec![Vec::new(); patterns.len()];
    let mut unreadable = Vec::new();
    for (rel, p) in walk(root, rs, &mut unreadable) {
        let Ok(bytes) = fs::read(&p) else {
            unreadable.push(rel);
            continue;
        };
        let text = decode_ignore(&bytes);
        for (i, line) in splitlines(&text).iter().enumerate() {
            if line.chars().count() > rs.max_line_chars {
                continue;
            }
            for (k, rx) in patterns.iter().enumerate() {
                if rx.is_match(line) {
                    hits[k].push(LineRef { file: rel.clone(), line: i + 1 });
                }
            }
        }
    }
    unreadable.sort();
    (hits, unreadable)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("aegis_detect_{name}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn embedded_rules_compile_in_order() {
        let rs = RuleSet::embedded().unwrap();
        assert_eq!(rs.ids()[0], "RSA_KEYGEN");
        assert_eq!(rs.rules.len(), 10);
        assert_eq!(rs.sha256.len(), 64);
    }

    #[test]
    fn kex_is_hndl_not_tnfl_and_signature_is_tnfl() {
        let d = tmp("axes");
        fs::write(d.join("a.rs"), "use ed25519_dalek::Keypair;\nlet k = X25519::new();\n").unwrap();
        let inv = scan(&d, &RuleSet::embedded().unwrap()).unwrap();
        assert_eq!(inv.files_scanned, 1);
        let ed = inv.findings.iter().find(|f| f.rule == "ED25519").unwrap();
        assert!(ed.trust_now_forge_later && !ed.harvest_now_decrypt_later);
        let kx = inv.findings.iter().find(|f| f.rule == "ECDH_X25519").unwrap();
        assert!(kx.harvest_now_decrypt_later && !kx.trust_now_forge_later);
    }

    #[test]
    fn es256_lookahead_rewrite_matches_python_semantics() {
        let rs = RuleSet::embedded().unwrap();
        let jwt = &rs.rules.iter().find(|(r, _)| r.id == "JWT_CLASSICAL").unwrap().1;
        assert!(jwt.is_match("alg = 'ES256'"));
        assert!(jwt.is_match("ES256"));
        assert!(!jwt.is_match("ES2560"));
    }

    #[test]
    fn splitlines_matches_python() {
        assert_eq!(splitlines("a\r\nb\rc\nd\u{2028}e\n"), vec!["a", "b", "c", "d", "e"]);
        assert_eq!(splitlines("a\n\nb"), vec!["a", "", "b"]);
        assert!(splitlines("").is_empty());
    }

    #[test]
    fn decode_ignore_drops_invalid_bytes() {
        assert_eq!(decode_ignore(b"RS\xffA\xc3"), "RSA");
    }

    #[test]
    fn scan_is_byte_deterministic_and_path_free() {
        let d = tmp("det");
        fs::create_dir_all(d.join("z/node_modules")).unwrap();
        fs::write(d.join("z/b.py"), "import hashlib\nhashlib.md5(x)\n").unwrap();
        fs::write(d.join("a.go"), "key, _ := rsa.GenerateKey(r, 2048) // RSA\n").unwrap();
        fs::write(d.join("z/node_modules/x.js"), "RSA\n").unwrap();
        let rs = RuleSet::embedded().unwrap();
        let a = serde_json::to_string(&scan(&d, &rs).unwrap()).unwrap();
        let b = serde_json::to_string(&scan(&d, &rs).unwrap()).unwrap();
        assert_eq!(a, b);
        assert!(!a.contains(d.to_str().unwrap()), "absolute path leaked");
        assert!(!a.contains("node_modules"), "skip dir scanned");
    }
}
