// aegis-migrate: Rust production track, scanner parity with the Python reference engine.
// Workers: Mapper (done, in-engine) | Refactorer | Differential Verifier | Mutation Gatekeeper
// Attestation bundles are Merkle-committed (SHA3-256) and ML-DSA-65 signed by the
// reference engine in v0.2; native ML-DSA signing lands with the ml-dsa crate wiring.
use regex::Regex;
use serde::Serialize;
use sha3::{Digest, Sha3_256};
use std::{env, fs, path::Path};
use walkdir::WalkDir;

#[derive(Serialize, Clone)]
struct Finding { rule: &'static str, file: String, line: usize, algorithm: &'static str,
    severity: u8, harvest_now_decrypt_later: bool, replacement: &'static str,
    trust_now_forge_later: bool, tnfl_long_lived: bool }
const TNFL_KEYWORDS: [&str; 20] = ["cert","checkpoint","audit","attest","notar","timestamp",
    "archive","ledger","evidence","finality","finalized","block","root","codesign",
    "code_sign","code-sign","firmware","release","provenance","history"];
fn tnfl_base(rule: &str) -> bool { matches!(rule, "RSA_KEYGEN"|"ECDSA"|"ED25519"|"DSA_DH"|"JWT"|"X509") }

fn rules() -> Vec<(&'static str, Regex, &'static str, u8, bool, &'static str)> {
    let mk = |p: &str| Regex::new(p).unwrap();
    vec![
        ("RSA_KEYGEN", mk(r"\bRSA\b|rsa::|RsaKeyPair|PKCS1|pkcs1"), "RSA", 9, true, "ML-DSA-65 / ML-KEM-768"),
        ("ECDSA", mk(r"ecdsa|ECDSA|P256|P384|secp256k1|secp256r1"), "ECDSA/ECDH", 9, true, "ML-DSA-65 / ML-KEM-768 hybrid"),
        ("ED25519", mk(r"[Ee]d25519|ED25519"), "Ed25519", 8, false, "ML-DSA-65 hybrid"),
        ("X25519", mk(r"X25519|ECDH|Curve25519|curve25519|x25519"), "X25519/ECDH", 10, true, "Hybrid X25519 + ML-KEM-768"),
        ("SHA1_MD5", mk(r"SHA-?1|MD5|sha1\(|md5\("), "SHA-1/MD5", 6, false, "SHA-256/SHA3-256"),
        ("JWT", mk(r"jsonwebtoken|jwt\.sign|RS256|ES256"), "JWT RS256/ES256", 8, false, "Hybrid ML-DSA JWT"),
        ("X509", mk(r"x509|X509|ASN\.1"), "X.509 / ASN.1", 7, false, "Hybrid X.509: ML-DSA-65 end-entity (FIPS 204), SLH-DSA root/offline CA (FIPS 205)"),
        ("TLS", mk(r"tls|TLS|openssl|rustls|boringssl"), "TLS stack reference", 7, true, "TLS 1.3 with hybrid ML-KEM key exchange"),
        ("DSA_DH", mk(r"\bDSA\b|DiffieHellman|\bdh_key|modp"), "DSA/DH", 8, true, "ML-DSA-65 / ML-KEM-1024"),
        ("AES_ECB", mk(r"AES.*ECB|MODE_ECB|aes-.*-ecb"), "AES-ECB / weak mode", 5, false, "AES-256-GCM"),
    ]
}
const EXTS: [&str; 11] = ["rs","go","py","ts","js","java","cpp","cc","c","h","rb"];
fn scan(root: &Path) -> (Vec<Finding>, usize, usize) {
    let rs = rules(); let mut out = vec![]; let (mut files, mut loc) = (0, 0);
    for e in WalkDir::new(root).into_iter().filter_map(|e| e.ok()) {
        let p = e.path();
        if p.is_dir() { if let Some(n) = p.file_name().and_then(|s| s.to_str()) {
            if ["target",".git","node_modules","vendor","__pycache__",".venv"].contains(&n) { continue; } } continue; }
        let ext = p.extension().and_then(|s| s.to_str()).unwrap_or("");
        if !EXTS.contains(&ext) { continue; }
        let Ok(text) = fs::read_to_string(p) else { continue };
        files += 1;
        for (i, line) in text.lines().enumerate() { loc += 1;
            if line.len() > 2000 { continue; }
            for (id, rx, alg, sev, hndl, rep) in &rs { if rx.is_match(line) {
                let rel = p.strip_prefix(root).unwrap_or(p).display().to_string();
                let tnfl = tnfl_base(id);
                let ctx = format!("{} {}", line, rel).to_lowercase();
                let long_lived = tnfl && TNFL_KEYWORDS.iter().any(|k| ctx.contains(k));
                out.push(Finding { rule: id, file: rel, line: i + 1, algorithm: alg, severity: *sev,
                    harvest_now_decrypt_later: *hndl, replacement: rep,
                    trust_now_forge_later: tnfl, tnfl_long_lived: long_lived });
                break; } } }
    }
    out.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.file.cmp(&b.file)).then(a.line.cmp(&b.line)));
    (out, files, loc)
}
fn merkle_root(leaves: &[String]) -> String {
    let h = |b: &[u8]| { let mut x = Sha3_256::new(); x.update(b); hex::encode(x.finalize()) };
    if leaves.is_empty() { return h(b"empty"); }
    let mut level: Vec<String> = leaves.iter().map(|l| h(l.as_bytes())).collect();
    while level.len() > 1 { let mut next = vec![];
        for pair in level.chunks(2) { let s = if pair.len() == 2 { format!("{}{}", pair[0], pair[1]) } else { format!("{}{}", pair[0], pair[0]) };
            next.push(h(s.as_bytes())); }
        level = next; }
    level[0].clone()
}
mod hex { pub fn encode(b: impl AsRef<[u8]>) -> String { b.as_ref().iter().map(|x| format!("{:02x}", x)).collect() } }
fn main() {
    let args: Vec<String> = env::args().collect();
    if args.len() < 3 || args[1] != "scan" { eprintln!("Usage: aegis-migrate scan <repo-path>"); std::process::exit(2); }
    let root = Path::new(&args[2]);
    let (findings, files, loc) = scan(root);
    let hndl = findings.iter().filter(|f| f.harvest_now_decrypt_later).count();
    let leaves: Vec<String> = findings.iter().map(|f| serde_json::to_string(f).unwrap()).collect();
    println!("aegis-migrate 0.2.0 (Rust) scan of {}", root.display());
    let tnfl = findings.iter().filter(|f| f.trust_now_forge_later).count();
    let tnfl_ll = findings.iter().filter(|f| f.tnfl_long_lived).count();
    println!("files={} lines={} findings={} harvest_now_decrypt_later={} trust_now_forge_later={} tnfl_long_lived={}", files, loc, findings.len(), hndl, tnfl, tnfl_ll);
    println!("merkle_root={}", merkle_root(&leaves));
    println!("standards: FIPS 203 ML-KEM (key establishment) | FIPS 204 ML-DSA (signatures) | FIPS 205 SLH-DSA (hash-based long-lived signatures)");
    for f in &findings { println!("  [sev {}] {} {}:{} -> {}", f.severity, f.algorithm, f.file, f.line, f.replacement); }
    // Planner parity: per-algorithm migration plan, P0 = any HNDL site in the group.
    let mut groups: std::collections::BTreeMap<&str, (usize, bool, &str)> = std::collections::BTreeMap::new();
    for f in &findings { let e = groups.entry(f.algorithm).or_insert((0, false, f.replacement));
        e.0 += 1; e.1 = e.1 || f.harvest_now_decrypt_later; }
    let mut plan: Vec<_> = groups.iter().collect();
    plan.sort_by(|a, b| b.1.1.cmp(&a.1.1).then(b.1.0.cmp(&a.1.0)));
    println!("migration plan:");
    for (alg, (n, hndl, rep)) in plan { println!("  [{}] {} x{} -> {}", if *hndl { "P0" } else { "P1" }, alg, n, rep); }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn merkle_empty_is_stable() { assert_eq!(merkle_root(&[]).len(), 64); }
    #[test]
    fn scan_finds_ed25519() {
        let dir = std::env::temp_dir().join("aegis_test_scan");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("a.rs"), "use ed25519_dalek::Keypair;\nlet k = X25519::new();\n").unwrap();
        let (f, files, _) = scan(&dir);
        assert_eq!(files, 1); assert_eq!(f.len(), 2);
        assert!(f.iter().any(|x| x.harvest_now_decrypt_later));
        let ed = f.iter().find(|x| x.algorithm == "Ed25519").unwrap();
        assert!(ed.trust_now_forge_later, "Ed25519 is a TNFL surface");
        let kex = f.iter().find(|x| x.algorithm == "X25519/ECDH").unwrap();
        assert!(!kex.trust_now_forge_later, "key agreement is HNDL, not TNFL");
    }
}
