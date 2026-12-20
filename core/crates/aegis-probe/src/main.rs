//! aegis-probe: negotiated-mode probes. The only Core binary that opens a socket, and only to an explicit target.
//!
//!   aegis-probe tls --target host:port [--sni name] [--mode transitional|pqc-required] [--profile fips|cnsa2]
//!   aegis-probe ssh --target host:port [--mode transitional|pqc-required] [--profile fips|cnsa2]
//!   aegis-probe ike --target host:port [--mode transitional|pqc-required] [--profile fips|cnsa2]   (UDP, IKEv2 + IKEv1)
//!
//! A negotiated PQC algorithm must also satisfy the matrix profile (same rules as `aegis-core equiv`).
//!
//! Exit: 0 every suite passed, 1 a violation (no PQC, classical preferred, classical fallback enabled, KEX_NOT_AUTH
//! under pqc-required), 2 could not evaluate (connect failure, malformed reply, bad arguments).

use aegis_detect::RuleSet;
use aegis_policy::matrix::{target_errors, Matrix};
use aegis_probe::ike::{self, Datagram, IkeResult, Ikev1Result, Proposal};
use aegis_probe::*;
use serde::Serialize;
use std::net::{TcpStream, ToSocketAddrs, UdpSocket};
use std::process::ExitCode;
use std::time::Duration;

const USAGE: &str =
    "usage: aegis-probe tls|ssh|ike --target host:port [--sni name] [--mode transitional|pqc-required] [--profile fips|cnsa2]";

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
    profile: String,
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
    profile: String,
}

fn parse(a: &[String]) -> Result<Args, String> {
    let proto = a.first().ok_or(USAGE)?.clone();
    if proto != "tls" && proto != "ssh" && proto != "ike" {
        return Err(USAGE.into());
    }
    let (mut target, mut sni, mut mode, mut profile) = (None, None, "pqc-required".to_string(), "fips".to_string());
    let mut i = 1;
    while i < a.len() {
        let v = a.get(i + 1).ok_or(USAGE)?.clone();
        match a[i].as_str() {
            "--target" => target = Some(v),
            "--sni" => sni = Some(v),
            "--mode" if v == "transitional" || v == "pqc-required" => mode = v,
            "--profile" if v == "fips" || v == "cnsa2" => profile = v,
            _ => return Err(USAGE.into()),
        }
        i += 2;
    }
    Ok(Args { proto, target: target.ok_or(USAGE)?, sni, mode, profile })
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

/// Profile errors for a negotiated PQC algorithm (same rules as `aegis-core equiv`).
fn profile_errors(m: &Matrix, a: &Args, id: &str) -> Vec<String> {
    let id = id.trim_end_matches("@openssh.com");
    match m.target(id) {
        Some(t) => target_errors(t, &m.profiles[&a.profile], 0, None),
        None => vec![format!("E_UNKNOWN_TO: {id} is not in the matrix")],
    }
}

/// PQC candidates in matrix order, profile-compliant ones first, so a server that supports a compliant choice is
/// given the chance to make it.
fn ordered<T: Clone>(m: &Matrix, a: &Args, items: Vec<(String, T)>) -> Vec<T> {
    let (ok, rest): (Vec<_>, Vec<_>) = items.into_iter().partition(|(id, _)| profile_errors(m, a, id).is_empty());
    ok.into_iter().chain(rest).map(|(_, x)| x).collect()
}

fn dedup(v: Vec<String>) -> Vec<String> {
    let mut seen = std::collections::BTreeSet::new();
    v.into_iter().filter(|x| seen.insert(x.clone())).collect()
}

fn run_tls(a: &Args, m: &Matrix) -> Result<Report, String> {
    let pqc: Vec<u16> =
        ordered(m, a, m.targets.iter().filter_map(|t| t.tls_group.map(|g| (t.id.clone(), g))).collect());
    let classical: Vec<u16> = TLS_CLASSICAL.iter().map(|(g, _)| *g).collect();
    let mixed: Vec<u16> = pqc.iter().chain(classical.iter()).copied().collect();
    let (mut suites, mut violations, mut warnings) = (Vec::new(), Vec::new(), Vec::new());
    let fallback = |what: String, warnings: &mut Vec<String>| -> (&'static str, String) {
        if a.mode == "transitional" {
            warnings.push(format!("classical fallback enabled: {what} (permitted in transitional mode)"));
            ("pass", format!("{what} (transitional mode)"))
        } else {
            ("fail", format!("CLASSICAL_FALLBACK_ENABLED: {what}"))
        }
    };
    for (name, offer) in
        [("pqc_only", &pqc), ("mixed_pqc_first", &mixed), ("classical_only", &classical), ("tls12_classical", &vec![])]
    {
        let mut s = connect(&a.target)?;
        let (o, h) = if name == "tls12_classical" {
            tls_send(&mut s, &client_hello_tls12(a.sni.as_deref()))
        } else {
            tls_exchange(&mut s, offer, a.sni.as_deref())
        };
        if let TlsOutcome::Malformed { reason } = &o {
            return Err(format!("{name}: malformed server reply: {reason}"));
        }
        let (selected, class) = match &o {
            TlsOutcome::Selected { group, .. } => {
                let (n, c) = tls_name(m, *group);
                (Some(n), c)
            }
            TlsOutcome::Tls12 { cipher_suite } => (Some(format!("TLS 1.2 suite 0x{cipher_suite:04x}")), "classical"),
            _ => (None, "none"),
        };
        let unoffered = match &o {
            TlsOutcome::Selected { group, .. } => !offer.contains(group),
            TlsOutcome::Tls12 { .. } => name != "tls12_classical",
            _ => false,
        };
        let (verdict, reason) = if unoffered {
            ("fail", "SELECTED_UNOFFERED: server answered with something the client did not offer".to_string())
        } else {
            match (name, class) {
                ("pqc_only" | "mixed_pqc_first", "pqc") => {
                    let id = selected.clone().unwrap_or_default();
                    let errs = profile_errors(m, a, &id);
                    if errs.is_empty() {
                        ("pass", format!("negotiates {id}, compliant with profile {}", a.profile))
                    } else {
                        ("fail", format!("PROFILE_NONCOMPLIANT: {} ({})", id, errs.join("; ")))
                    }
                }
                ("pqc_only", _) => ("fail", "NO_PQC_KEX: server rejects every post-quantum group".into()),
                ("mixed_pqc_first", "classical") => {
                    ("fail", "CLASSICAL_PREFERRED: server picks classical although the client offers PQC".into())
                }
                ("mixed_pqc_first", _) => ("fail", "NO_COMMON_GROUP".into()),
                ("classical_only" | "tls12_classical", "none") => {
                    ("pass", "classical-only clients are refused".into())
                }
                _ => fallback(format!("{name}: a classical-only client gets {}", selected.clone().unwrap_or_default()),
                              &mut warnings),
            }
        };
        if verdict == "fail" {
            violations.push(reason.clone());
        }
        suites.push(Suite {
            name,
            offered: if name == "tls12_classical" {
                vec!["TLS 1.2: all ECDHE/DHE/RSA suites, all classical groups".into()]
            } else {
                offer.iter().map(|g| tls_name(m, *g).0).collect()
            },
            outcome: serde_json::to_value(&o).map_err(|e| e.to_string())?,
            selected,
            selected_class: class,
            transcript_sha256: Some(h),
            verdict,
            reason,
        });
    }
    let classical_accepted = suites[2].selected.is_some() || suites[3].selected.is_some();
    let kex_state = match (suites[0].selected_class == "pqc", classical_accepted) {
        (true, false) => "pqc",
        (true, true) => "mixed",
        _ => "classical",
    };
    Ok(finish("tls", a, m, suites, kex_state,
        "not_observed: TLS 1.3 encrypts the certificate; key exchange says nothing about authentication".into(),
        dedup(violations), dedup(warnings)))
}

fn run_ssh(a: &Args, m: &Matrix) -> Result<Report, String> {
    let mut s = connect(&a.target)?;
    let (banner, k, h) = ssh_read_kexinit(&mut s)?;
    let mut names: Vec<(String, String)> =
        m.targets.iter().filter(|t| t.ssh_kex).map(|t| (t.id.clone(), t.id.clone())).collect();
    names.push(("sntrup761x25519-sha512".into(), "sntrup761x25519-sha512@openssh.com".into()));
    let pqc_all: Vec<String> = names.iter().map(|(_, n)| n.clone()).collect();
    let pqc: Vec<String> = ordered(m, a, names);
    let pqc_ref: Vec<&str> = pqc.iter().map(String::as_str).collect();
    let (mut suites, mut violations, mut warnings) = (Vec::new(), Vec::new(), Vec::new());
    let neg = negotiate(&pqc_ref, &k.kex);
    let (v, r) = match neg {
        Some(n) => {
            let errs = profile_errors(m, a, n);
            if errs.is_empty() {
                ("pass", format!("negotiates {n}, compliant with profile {}", a.profile))
            } else {
                ("fail", format!("PROFILE_NONCOMPLIANT: {n} ({})", errs.join("; ")))
            }
        }
        None => ("fail", "NO_PQC_KEX: server lists no post-quantum key exchange".to_string()),
    };
    if v == "fail" {
        violations.push(r.clone());
    }
    suites.push(Suite { name: "pqc_only", offered: pqc.clone(),
        outcome: serde_json::json!({"server_kex": k.kex, "banner": banner}), selected: neg.map(String::from),
        selected_class: if neg.is_some() { "pqc" } else { "none" }, transcript_sha256: Some(h), verdict: v, reason: r });
    // Classical = everything the server lists that is neither a known PQC exchange nor a pseudo-algorithm.
    let classical: Vec<&String> = k.kex.iter().filter(|x| !pqc_all.contains(x) && !ssh_pseudo(x)).collect();
    let (v, r) = match (classical.first(), a.mode.as_str()) {
        (None, _) => ("pass", "classical-only clients are refused (no classical key exchange listed)".to_string()),
        (Some(_), "transitional") => {
            warnings.push(format!("classical fallback enabled: {} (permitted in transitional mode)",
                classical.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(",")));
            ("pass", "classical-only clients accepted (transitional mode)".to_string())
        }
        (Some(_), _) => {
            let msg = format!("CLASSICAL_FALLBACK_ENABLED: server accepts {}",
                classical.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(","));
            violations.push(msg.clone());
            ("fail", msg)
        }
    };
    suites.push(Suite { name: "classical_only", offered: vec!["any non-PQC key exchange".into()],
        outcome: serde_json::json!({"server_classical_kex": classical}), selected: classical.first().map(|s| s.to_string()),
        selected_class: if classical.is_empty() { "none" } else { "classical" }, transcript_sha256: None, verdict: v, reason: r });
    let pq_hk: Vec<&String> = k.host_key.iter().filter(|x| { let l = x.to_lowercase(); l.contains("mldsa") || l.contains("ml-dsa") || l.contains("slh") }).collect();
    let hk = negotiate(SSH_HOSTKEYS, &k.host_key);
    let auth_state = if pq_hk.is_empty() {
        format!("classical: host key {}", hk.unwrap_or("none of the probed algorithms"))
    } else {
        format!("pqc available: {}", pq_hk.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(","))
    };
    let kex_state = match (neg.is_some(), !classical.is_empty()) { (true, true) => "mixed", (true, false) => "pqc", _ => "classical" };
    if neg.is_some() && pq_hk.is_empty() {
        let msg = "KEX_NOT_AUTH: post-quantum key exchange but classical host-key authentication".to_string();
        if a.mode == "pqc-required" { violations.push(msg) } else { warnings.push(msg) }
    }
    Ok(finish("ssh", a, m, suites, kex_state, auth_state, violations, warnings))
}

/// Connected UDP socket with a fixed retransmit schedule (3 sends, 2 s apart). Silence or an ICMP error is Err.
struct Udp(UdpSocket);

impl Udp {
    fn open(target: &str) -> Result<Udp, String> {
        let addr = target.to_socket_addrs().map_err(|e| format!("{target}: {e}"))?.next().ok_or("no address")?;
        let s = UdpSocket::bind(if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }).map_err(|e| e.to_string())?;
        s.connect(addr).map_err(|e| format!("{target}: {e}"))?;
        s.set_read_timeout(Some(Duration::from_secs(2))).map_err(|e| e.to_string())?;
        Ok(Udp(s))
    }
}

impl Datagram for Udp {
    fn round_trip(&mut self, req: &[u8], spi: &[u8; 8]) -> Result<Vec<u8>, String> {
        let mut buf = vec![0u8; 65535];
        for _ in 0..3 {
            self.0.send(req).map_err(|e| e.to_string())?;
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            while std::time::Instant::now() < deadline {
                match self.0.recv(&mut buf) {
                    Ok(n) if n >= 8 && &buf[..8] == spi => return Ok(buf[..n].to_vec()),
                    Ok(_) => continue,
                    Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => break,
                    Err(e) => return Err(e.to_string()),
                }
            }
        }
        Err("no reply after 3 transmissions".into())
    }
}

/// ML-KEM encapsulation-key length for an IKE Transform ID, from the AlgorithmRegistry.
fn mlkem_ek_len(m: &Matrix, reg: &aegis_policy::registry::Registry, id: u16) -> Option<usize> {
    let t = m.targets.iter().find(|t| t.ike_ke == Some(id))?;
    reg.param(&t.id, "ek").map(|v| v as usize)
}

fn ike_name(m: &Matrix, g: u16) -> (String, bool) {
    if let Some(t) = m.targets.iter().find(|t| t.ike_ke == Some(g)) {
        return (t.id.clone(), true);
    }
    match ike::IKE_CLASSICAL.iter().find(|(c, _)| *c == g) {
        Some((_, n)) => (n.to_string(), false),
        None => (format!("ke#{g}"), false),
    }
}

fn run_ike(a: &Args, m: &Matrix) -> Result<Report, String> {
    let pqc: Vec<u16> =
        ordered(m, a, m.targets.iter().filter_map(|t| t.ike_ke.map(|g| (t.id.clone(), g))).collect());
    let reg = aegis_policy::registry::Registry::embedded(m)?;
    let ek = |g: u16| mlkem_ek_len(m, &reg, g);
    let classical: Vec<u16> = ike::IKE_CLASSICAL.iter().map(|(g, _)| *g).collect();
    // Hybrid Type-4 groups: only those with a public value the second round can send, so the ADDKE choice is always
    // observable. The remaining classical groups are offered (without ADDKE) in classical_only.
    let encodable: Vec<u16> = classical.iter().copied().filter(|g| ike::canonical_ke(*g, ek).is_some()).collect();
    let pair = |ke: &Vec<u16>, addke1: &Vec<u16>| -> Vec<Proposal> {
        [true, false].iter().map(|aead| Proposal { aead: *aead, ke: ke.clone(), addke1: addke1.clone() }).collect()
    };
    let pqc_props: Vec<Proposal> = pair(&pqc, &vec![]).into_iter().chain(pair(&encodable, &pqc)).collect();
    let classical_props = pair(&classical, &vec![]);
    let mixed: Vec<Proposal> = pqc_props.iter().chain(classical_props.iter()).cloned().collect();
    let describe = |props: &[Proposal]| -> Vec<String> {
        props.iter().map(|p| {
            let names = |v: &[u16]| v.iter().map(|g| ike_name(m, *g).0).collect::<Vec<_>>().join(",");
            let mut d = format!("{} KE[{}]", if p.aead { "AEAD" } else { "CBC+INTEG" }, names(&p.ke));
            if !p.addke1.is_empty() {
                d += &format!(" ADDKE1[{}]", names(&p.addke1));
            }
            d
        }).collect()
    };
    let mut udp = Udp::open(&a.target)?;
    let profile = &m.profiles[&a.profile];
    let (mut suites, mut violations, mut warnings) = (Vec::new(), Vec::new(), Vec::new());
    let mut results = Vec::new();
    for (name, props) in [("pqc_only", &pqc_props), ("mixed_pqc_first", &mixed), ("classical_only", &classical_props)] {
        let (rounds, res, h) = ike::ike_suite(&mut udp, name, props, &ek);
        let (ke, addke) = match &res {
            IkeResult::Selected { ke, addke } => (*ke, addke.clone()),
            IkeResult::Refused => (0, vec![]),
            IkeResult::KeOnly { ke } => return Err(format!("{name}: selected {ke} but its ADDKE choice is not observable")),
            IkeResult::Error { reason } => return Err(format!("{name}: {reason}")),
        };
        let selected_ids: Vec<u16> = if ke == 0 { vec![] } else { std::iter::once(ke).chain(addke.iter().copied()).collect() };
        let named: Vec<(String, bool)> = selected_ids.iter().map(|g| ike_name(m, *g)).collect();
        let selected = (!named.is_empty()).then(|| named.iter().map(|x| x.0.clone()).collect::<Vec<_>>().join("+"));
        let has_pqc = named.iter().any(|x| x.1);
        let class = if named.is_empty() { "none" } else if has_pqc { "pqc" } else { "classical" };
        let offered_ok = ke == 0 || props.iter().any(|p| p.ke.contains(&ke) && if p.addke1.is_empty() {
            addke.is_empty() } else { addke.len() == 1 && p.addke1.contains(&addke[0]) });
        let (verdict, reason) = if !offered_ok {
            ("fail", format!("SELECTED_UNOFFERED: responder selected {} which no offered proposal contains",
                             selected.clone().unwrap_or_default()))
        } else {
            match (name, class) {
                ("pqc_only" | "mixed_pqc_first", "pqc") => {
                    let id = selected.clone().unwrap_or_default();
                    let mut errs: Vec<String> =
                        named.iter().filter(|x| x.1).flat_map(|x| profile_errors(m, a, &x.0)).collect();
                    if named.iter().any(|x| !x.1) && !profile.allow_hybrid {
                        errs.push(format!("E_HYBRID: profile does not accept hybrid {id} (RFC 9370 classical + ML-KEM)"));
                    }
                    if errs.is_empty() {
                        ("pass", format!("negotiates {id}, compliant with profile {}", a.profile))
                    } else {
                        ("fail", format!("PROFILE_NONCOMPLIANT: {id} ({})", errs.join("; ")))
                    }
                }
                ("pqc_only", _) => ("fail", "NO_PQC_KEX: responder rejects every ML-KEM proposal (pure and RFC 9370)".into()),
                ("mixed_pqc_first", "classical") => {
                    ("fail", "CLASSICAL_PREFERRED: responder picks classical although the initiator offers ML-KEM".into())
                }
                ("mixed_pqc_first", _) => ("fail", "NO_COMMON_PROPOSAL".into()),
                ("classical_only", "none") => {
                    ("pass", "classical-only initiators are refused for the offered transform set (NO_PROPOSAL_CHOSEN)".into())
                }
                _ => {
                    let what = format!("classical_only: a classical-only initiator gets {}", selected.clone().unwrap_or_default());
                    if a.mode == "transitional" {
                        warnings.push(format!("classical fallback enabled: {what} (permitted in transitional mode)"));
                        ("pass", format!("{what} (transitional mode)"))
                    } else {
                        ("fail", format!("CLASSICAL_FALLBACK_ENABLED: {what}"))
                    }
                }
            }
        };
        if verdict == "fail" {
            violations.push(reason.clone());
        }
        results.push(res);
        suites.push(Suite { name, offered: describe(props), outcome: serde_json::to_value(&rounds).map_err(|e| e.to_string())?,
            selected, selected_class: class, transcript_sha256: Some(h), verdict, reason });
    }
    // Control: a NO_PROPOSAL_CHOSEN everywhere means the non-KE transforms never matched, so nothing about key
    // exchange was learned.
    if results.iter().all(|r| *r == IkeResult::Refused) {
        return Err("no suite got a proposal accepted (ENCR/PRF/INTEG mismatch?): key exchange cannot be evaluated".into());
    }
    // IKEv1: every IKEv1 key exchange is classical. One Main Mode message per bounded offer; stop at the first
    // acceptance or the first silence. Refused only if every message got an explicit NO-PROPOSAL-CHOSEN.
    let mut v1 = Ikev1Result::Refused;
    let mut v1_sent = Vec::new();
    for (i, offer) in ike::ikev1_offers().iter().enumerate() {
        let spi: [u8; 8] = {
            use sha2::Digest;
            sha2::Sha256::digest(format!("aegis-probe ikev1 {i}").as_bytes())[..8].try_into().unwrap_or([1; 8])
        };
        let req = ike::ikev1_main_mode(spi, offer);
        v1_sent.extend_from_slice(&req);
        v1 = match udp.round_trip(&req, &spi) {
            Ok(r) => ike::parse_ikev1_reply(&r, &spi),
            Err(e) => Ikev1Result::NotObserved { reason: e },
        };
        if v1 != Ikev1Result::Refused {
            break;
        }
    }
    let (verdict, reason, selected, class) = match &v1 {
        Ikev1Result::Accepted { group } => {
            let g = group.map(|g| ike_name(m, g).0).unwrap_or_else(|| "a classical group".into());
            let what = format!("ikev1_classical: an IKEv1 initiator gets Main Mode with {g}");
            let (v, r) = if a.mode == "transitional" {
                warnings.push(format!("classical fallback enabled: {what} (permitted in transitional mode)"));
                ("pass", format!("{what} (transitional mode)"))
            } else {
                violations.push(format!("CLASSICAL_FALLBACK_ENABLED: {what}"));
                ("fail", format!("CLASSICAL_FALLBACK_ENABLED: {what}"))
            };
            (v, r, Some(format!("IKEv1 {g}")), "classical")
        }
        Ikev1Result::Refused => ("pass", "IKEv1 initiators are refused for the offered transform set (NO-PROPOSAL-CHOSEN)".to_string(), None, "none"),
        Ikev1Result::NotObserved { reason } => {
            warnings.push(format!("IKEv1 not observed ({reason}): silence is not proof that IKEv1 is disabled"));
            ("pass", format!("not observed: {reason}"), None, "none")
        }
    };
    suites.push(Suite { name: "ikev1_classical", offered: vec!["IKEv1 Main Mode: AES-128/192/256, 3DES x SHA2/SHA1/MD5 x PSK/RSA/XAUTH x MODP-768..4096, ECP-256/384/521 (64 transforms per message)".into()],
        outcome: serde_json::to_value(&v1).map_err(|e| e.to_string())?, selected, selected_class: class,
        transcript_sha256: Some({ use sha2::Digest; format!("{:x}", sha2::Sha256::digest(&v1_sent)) }), verdict, reason });
    let classical_accepted = suites[2].selected.is_some() || suites[3].selected.is_some();
    let kex_state = match (suites[0].selected_class == "pqc", classical_accepted) {
        (true, false) => "pqc",
        (true, true) => "mixed",
        _ => "classical",
    };
    Ok(finish("ike", a, m, suites, kex_state,
        "not_observed: IKEv2 authenticates inside the encrypted IKE_AUTH exchange; key exchange says nothing about authentication".into(),
        dedup(violations), dedup(warnings)))
}

#[allow(clippy::too_many_arguments)]
fn finish(protocol: &'static str, a: &Args, m: &Matrix, suites: Vec<Suite>, kex_state: &'static str, auth_state: String,
          violations: Vec<String>, warnings: Vec<String>) -> Report {
    let compliant = violations.is_empty();
    Report { tool: "aegis-probe", protocol, target: a.target.clone(), mode: a.mode.clone(), profile: a.profile.clone(), matrix_sha256: m.sha256.clone(),
             suites, kex_state, auth_state, violations, warnings, compliant, exit_code: if compliant { 0 } else { 1 } }
}

fn main() -> ExitCode {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let r = (|| -> Result<Report, String> {
        let a = parse(&argv)?;
        let rs = RuleSet::embedded()?;
        let m = Matrix::embedded(&rs)?;
        match a.proto.as_str() {
            "tls" => run_tls(&a, &m),
            "ssh" => run_ssh(&a, &m),
            _ => run_ike(&a, &m),
        }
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
