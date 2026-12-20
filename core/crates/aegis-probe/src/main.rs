//! aegis-probe: negotiated-mode probes. The only Core binary that opens a socket, and only to an explicit target.
//!
//!   aegis-probe tls --target host:port [--sni name] [--mode transitional|pqc-required]
//!   aegis-probe ssh --target host:port [--mode transitional|pqc-required]
//!
//! Exit: 0 every suite passed, 1 a violation (no PQC, classical preferred, classical fallback enabled, KEX_NOT_AUTH
//! under pqc-required), 2 could not evaluate (connect failure, malformed reply, bad arguments).

use aegis_detect::RuleSet;
use aegis_policy::matrix::Matrix;
use aegis_probe::*;
use serde::Serialize;
use std::net::{TcpStream, ToSocketAddrs};
use std::process::ExitCode;
use std::time::Duration;

const USAGE: &str = "usage: aegis-probe tls|ssh --target host:port [--sni name] [--mode transitional|pqc-required]";

#[derive(Serialize)]
struct Suite {
    name: &'static str,
    offered: Vec<String>,
    outcome: serde_json::Value,
    selected: Option<String>,
    selected_class: &'static str,
    transcript_sha256: Option<String>,
    verdict: &'static str,
    reason: String,
}

#[derive(Serialize)]
struct Report {
    tool: &'static str,
    protocol: &'static str,
    target: String,
    mode: String,
    matrix_sha256: String,
    suites: Vec<Suite>,
    kex_state: &'static str,
    auth_state: String,
    violations: Vec<String>,
    warnings: Vec<String>,
    compliant: bool,
    exit_code: i32,
}

struct Args {
    proto: String,
    target: String,
    sni: Option<String>,
    mode: String,
}

fn parse(a: &[String]) -> Result<Args, String> {
    let proto = a.first().ok_or(USAGE)?.clone();
    if proto != "tls" && proto != "ssh" {
        return Err(USAGE.into());
    }
    let (mut target, mut sni, mut mode) = (None, None, "pqc-required".to_string());
    let mut i = 1;
    while i < a.len() {
        let v = a.get(i + 1).ok_or(USAGE)?.clone();
        match a[i].as_str() {
            "--target" => target = Some(v),
            "--sni" => sni = Some(v),
            "--mode" if v == "transitional" || v == "pqc-required" => mode = v,
            _ => return Err(USAGE.into()),
        }
        i += 2;
    }
    Ok(Args { proto, target: target.ok_or(USAGE)?, sni, mode })
}

fn connect(target: &str) -> Result<TcpStream, String> {
    let addr = target.to_socket_addrs().map_err(|e| format!("{target}: {e}"))?.next().ok_or("no address")?;
    let s = TcpStream::connect_timeout(&addr, Duration::from_secs(10)).map_err(|e| format!("{target}: {e}"))?;
    s.set_read_timeout(Some(Duration::from_secs(10))).ok();
    s.set_write_timeout(Some(Duration::from_secs(10))).ok();
    Ok(s)
}

fn tls_name(m: &Matrix, g: u16) -> (String, &'static str) {
    if let Some(t) = m.targets.iter().find(|t| t.tls_group == Some(g)) {
        return (t.id.clone(), "pqc");
    }
    if let Some((_, n)) = TLS_CLASSICAL.iter().find(|(c, _)| *c == g) {
        return (n.to_string(), "classical");
    }
    (format!("0x{g:04x}"), "unknown")
}

fn run_tls(a: &Args, m: &Matrix) -> Result<Report, String> {
    let pqc: Vec<u16> = m.targets.iter().filter_map(|t| t.tls_group).collect();
    let classical: Vec<u16> = vec![0x001d, 0x0017, 0x0018];
    let mixed: Vec<u16> = pqc.iter().chain(classical.iter()).copied().collect();
    let (mut suites, mut violations, mut warnings) = (Vec::new(), Vec::new(), Vec::new());
    for (name, offer) in [("pqc_only", &pqc), ("mixed_pqc_first", &mixed), ("classical_only", &classical)] {
        let mut s = connect(&a.target)?;
        let (o, h) = tls_exchange(&mut s, offer, a.sni.as_deref());
        if let TlsOutcome::Malformed { reason } = &o {
            return Err(format!("{name}: malformed server reply: {reason}"));
        }
        let (selected, class) = match &o {
            TlsOutcome::Selected { group, .. } => {
                let (n, c) = tls_name(m, *group);
                (Some(n), c)
            }
            _ => (None, "none"),
        };
        let offered_ok = match &o {
            TlsOutcome::Selected { group, .. } => offer.contains(group),
            _ => true,
        };
        let (verdict, reason) = if !offered_ok {
            ("fail", "SELECTED_UNOFFERED: server selected a group the client did not offer".to_string())
        } else {
            match (name, class) {
                ("pqc_only", "pqc") => ("pass", "server negotiates a post-quantum group".into()),
                ("pqc_only", _) => ("fail", "NO_PQC_KEX: server rejects every post-quantum group".into()),
                ("mixed_pqc_first", "pqc") => ("pass", "server prefers post-quantum when offered".into()),
                ("mixed_pqc_first", "classical") => {
                    ("fail", "CLASSICAL_PREFERRED: server picks classical although the client offers PQC".into())
                }
                ("mixed_pqc_first", _) => ("fail", "NO_COMMON_GROUP".into()),
                ("classical_only", "none") => ("pass", "classical-only clients are refused (no classical fallback)".into()),
                ("classical_only", _) if a.mode == "transitional" => {
                    warnings.push("classical fallback enabled (permitted in transitional mode)".into());
                    ("pass", "classical-only clients accepted (transitional mode)".into())
                }
                _ => ("fail", "CLASSICAL_FALLBACK_ENABLED: a classical-only client still gets a session".into()),
            }
        };
        if verdict == "fail" {
            violations.push(reason.clone());
        }
        suites.push(Suite {
            name,
            offered: offer.iter().map(|g| tls_name(m, *g).0).collect(),
            outcome: serde_json::to_value(&o).map_err(|e| e.to_string())?,
            selected,
            selected_class: class,
            transcript_sha256: Some(h),
            verdict,
            reason,
        });
    }
    let kex_state = if suites[0].verdict == "pass" {
        if suites[2].selected.is_some() { "mixed" } else { "pqc" }
    } else {
        "classical"
    };
    Ok(finish("tls", a, m, suites, kex_state,
        "not_observed: TLS 1.3 encrypts the certificate; key exchange says nothing about authentication".into(),
        violations, warnings))
}

fn run_ssh(a: &Args, m: &Matrix) -> Result<Report, String> {
    let mut s = connect(&a.target)?;
    let (banner, k, h) = ssh_read_kexinit(&mut s)?;
    let pqc: Vec<&str> = m.targets.iter().filter(|t| t.ssh_kex).map(|t| t.id.as_str())
        .flat_map(|id| if id == "sntrup761x25519-sha512" { vec![id, "sntrup761x25519-sha512@openssh.com"] } else { vec![id] })
        .collect();
    let (mut suites, mut violations, mut warnings) = (Vec::new(), Vec::new(), Vec::new());
    let neg = negotiate(&pqc, &k.kex);
    let (v, r) = match neg {
        Some(n) if n.starts_with("sntrup") => {
            violations.push(format!("NON_STANDARD_PQC: only {n} (not NIST-standardized) is available"));
            ("fail", format!("negotiates {n}, which is not FIPS 203"))
        }
        Some(n) => ("pass", format!("negotiates {n}")),
        None => {
            violations.push("NO_PQC_KEX: server lists no post-quantum key exchange".into());
            ("fail", "NO_PQC_KEX".into())
        }
    };
    suites.push(Suite { name: "pqc_only", offered: pqc.iter().map(|x| x.to_string()).collect(),
        outcome: serde_json::json!({"server_kex": k.kex, "banner": banner}), selected: neg.map(String::from),
        selected_class: if neg.is_some() { "pqc" } else { "none" }, transcript_sha256: Some(h), verdict: v, reason: r });
    let cneg = negotiate(SSH_CLASSICAL_KEX, &k.kex);
    let (v, r) = match (cneg, a.mode.as_str()) {
        (None, _) => ("pass", "classical-only clients are refused (no classical fallback)".to_string()),
        (Some(n), "transitional") => {
            warnings.push(format!("classical fallback enabled: {n} (permitted in transitional mode)"));
            ("pass", format!("classical-only clients negotiate {n} (transitional mode)"))
        }
        (Some(n), _) => {
            violations.push(format!("CLASSICAL_FALLBACK_ENABLED: classical-only clients negotiate {n}"));
            ("fail", format!("CLASSICAL_FALLBACK_ENABLED: {n}"))
        }
    };
    suites.push(Suite { name: "classical_only", offered: SSH_CLASSICAL_KEX.iter().map(|x| x.to_string()).collect(),
        outcome: serde_json::json!({"server_kex": k.kex}), selected: cneg.map(String::from),
        selected_class: if cneg.is_some() { "classical" } else { "none" }, transcript_sha256: None, verdict: v, reason: r });
    let pq_hk: Vec<&String> = k.host_key.iter().filter(|x| { let l = x.to_lowercase(); l.contains("mldsa") || l.contains("ml-dsa") || l.contains("slh") }).collect();
    let hk = negotiate(SSH_HOSTKEYS, &k.host_key);
    let auth_state = if pq_hk.is_empty() {
        format!("classical: host key {}", hk.unwrap_or("none of the probed algorithms"))
    } else {
        format!("pqc available: {}", pq_hk.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(","))
    };
    let kex_state = match (neg.is_some(), cneg.is_some()) { (true, true) => "mixed", (true, false) => "pqc", _ => "classical" };
    if neg.is_some() && pq_hk.is_empty() {
        let msg = "KEX_NOT_AUTH: post-quantum key exchange but classical host-key authentication".to_string();
        if a.mode == "pqc-required" { violations.push(msg) } else { warnings.push(msg) }
    }
    Ok(finish("ssh", a, m, suites, kex_state, auth_state, violations, warnings))
}

#[allow(clippy::too_many_arguments)]
fn finish(protocol: &'static str, a: &Args, m: &Matrix, suites: Vec<Suite>, kex_state: &'static str, auth_state: String,
          violations: Vec<String>, warnings: Vec<String>) -> Report {
    let compliant = violations.is_empty();
    Report { tool: "aegis-probe", protocol, target: a.target.clone(), mode: a.mode.clone(), matrix_sha256: m.sha256.clone(),
             suites, kex_state, auth_state, violations, warnings, compliant, exit_code: if compliant { 0 } else { 1 } }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let r = (|| -> Result<Report, String> {
        let a = parse(&argv)?;
        let rs = RuleSet::embedded()?;
        let m = Matrix::embedded(&rs)?;
        if a.proto == "tls" { run_tls(&a, &m) } else { run_ssh(&a, &m) }
    })();
    match r {
        Ok(rep) => {
            println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
            eprintln!("aegis-probe {}: {} (kex={} auth={})", rep.protocol,
                if rep.compliant { "PASS" } else { "FAIL" }, rep.kex_state, rep.auth_state);
            ExitCode::from(rep.exit_code as u8)
        }
        Err(e) => {
            eprintln!("aegis-probe: error: {e}");
            ExitCode::from(2)
        }
    }
}
