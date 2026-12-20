//! aegis-probe: deterministic negotiated-mode probes (ADR 0001, Phase 2). No crypto library, no AI, no heuristics.
//!
//! TLS 1.3: send a ClientHello that offers ONLY the groups under test and an EMPTY key_share. A server that supports
//! one of them must answer with a HelloRetryRequest naming the group it selected (RFC 8446 4.1.4); a server that
//! supports none must abort with an alert. No key material is ever sent or needed, and the handshake never
//! completes, so the result is the server's actual group selection, not its configuration file.
//! Limit: TLS 1.3 encrypts the certificate, so the authentication mode is NOT observed here. That is reported as
//! `auth: not_observed`, never inferred from key exchange.
//!
//! SSH: read the server's plaintext KEXINIT (RFC 4253 7.1). The negotiated key exchange and host-key algorithm are
//! a pure function of the client's and the server's ordered lists (first client algorithm the server also lists),
//! so they are computed exactly for each client offer. The host-key algorithm IS the authentication mode.

pub mod ike;

use serde::Serialize;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};

pub const HRR_RANDOM: [u8; 32] = [
    0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11,
    0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C,
];

/// Classical TLS groups (RFC 8446 / RFC 7919 codepoints).
pub const TLS_CLASSICAL: &[(u16, &str)] = &[
    (0x001d, "x25519"),
    (0x0017, "secp256r1"),
    (0x0018, "secp384r1"),
    (0x0019, "secp521r1"),
    (0x001e, "x448"),
    (0x001f, "brainpoolP256r1tls13"),
    (0x0020, "brainpoolP384r1tls13"),
    (0x0021, "brainpoolP512r1tls13"),
    (0x0100, "ffdhe2048"),
    (0x0101, "ffdhe3072"),
    (0x0102, "ffdhe4096"),
    (0x0103, "ffdhe6144"),
    (0x0104, "ffdhe8192"),
];
/// TLS 1.2 cipher suites: every one is classical key establishment (ECDHE, DHE or RSA key transport).
pub const TLS12_SUITES: &[u16] = &[0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0x009e, 0x009f, 0xccaa, 0xc009,
                                    0xc013, 0xc00a, 0xc014, 0x0033, 0x0039, 0x009c, 0x009d, 0x002f, 0x0035, 0x000a];
/// SSH KEXINIT pseudo-algorithms (extension signalling, not key exchange).
pub fn ssh_pseudo(name: &str) -> bool {
    name.starts_with("ext-info-") || name.starts_with("kex-strict-")
}
pub const SSH_HOSTKEYS: &[&str] = &["ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "rsa-sha2-512",
                                     "rsa-sha2-256"];

fn sha256_hex(b: &[u8]) -> String {
    Sha256::digest(b).iter().map(|x| format!("{x:02x}")).collect()
}

fn put16(v: &mut Vec<u8>, x: usize) {
    v.extend_from_slice(&(x as u16).to_be_bytes());
}

fn ext(out: &mut Vec<u8>, typ: u16, body: &[u8]) {
    out.extend_from_slice(&typ.to_be_bytes());
    put16(out, body.len());
    out.extend_from_slice(body);
}

/// A TLS 1.2-only ClientHello (no supported_versions) offering every classical suite and group.
pub fn client_hello_tls12(sni: Option<&str>) -> Vec<u8> {
    let groups: Vec<u16> = TLS_CLASSICAL.iter().map(|(g, _)| *g).collect();
    let mut exts = Vec::new();
    if let Some(name) = sni {
        let mut b = Vec::new();
        put16(&mut b, name.len() + 3);
        b.push(0);
        put16(&mut b, name.len());
        b.extend_from_slice(name.as_bytes());
        ext(&mut exts, 0, &b);
    }
    let mut g = Vec::new();
    put16(&mut g, groups.len() * 2);
    for x in &groups {
        g.extend_from_slice(&x.to_be_bytes());
    }
    ext(&mut exts, 10, &g);
    ext(&mut exts, 11, &[1, 0]); // ec_point_formats: uncompressed
    let sigs: [u16; 9] = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601];
    let mut sg = Vec::new();
    put16(&mut sg, sigs.len() * 2);
    for x in sigs {
        sg.extend_from_slice(&x.to_be_bytes());
    }
    ext(&mut exts, 13, &sg);
    ext(&mut exts, 0xff01, &[0]); // renegotiation_info (RFC 5746), required by many 1.2 stacks
    let seed = Sha256::digest(b"aegis-probe tls12");
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&seed[..32]);
    body.push(0);
    put16(&mut body, TLS12_SUITES.len() * 2);
    for c in TLS12_SUITES {
        body.extend_from_slice(&c.to_be_bytes());
    }
    body.extend_from_slice(&[1, 0]);
    put16(&mut body, exts.len());
    body.extend_from_slice(&exts);
    let mut hs = vec![1];
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend_from_slice(&body);
    let mut rec = vec![0x16, 0x03, 0x01];
    put16(&mut rec, hs.len());
    rec.extend_from_slice(&hs);
    rec
}

/// A TLS 1.3-only ClientHello offering exactly `groups`, with an empty key_share. `random` and `session_id` are
/// derived from the offer (SHA-256), so the bytes on the wire are reproducible: this is a probe, not a session.
pub fn client_hello(groups: &[u16], sni: Option<&str>) -> Vec<u8> {
    let seed = Sha256::digest(groups.iter().flat_map(|g| g.to_be_bytes()).chain(sni.unwrap_or("").bytes())
        .collect::<Vec<u8>>());
    let mut exts = Vec::new();
    if let Some(name) = sni {
        let mut b = Vec::new();
        put16(&mut b, name.len() + 3);
        b.push(0);
        put16(&mut b, name.len());
        b.extend_from_slice(name.as_bytes());
        ext(&mut exts, 0, &b);
    }
    ext(&mut exts, 43, &[2, 0x03, 0x04]); // supported_versions: TLS 1.3 only
    let mut g = Vec::new();
    put16(&mut g, groups.len() * 2);
    for x in groups {
        g.extend_from_slice(&x.to_be_bytes());
    }
    ext(&mut exts, 10, &g); // supported_groups
    ext(&mut exts, 51, &[0, 0]); // key_share: no shares -> forces HelloRetryRequest with the selected group
    let sigs: [u16; 11] = [0x0904, 0x0905, 0x0906, 0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807, 0x0401];
    let mut s = Vec::new();
    put16(&mut s, sigs.len() * 2);
    for x in sigs {
        s.extend_from_slice(&x.to_be_bytes());
    }
    ext(&mut exts, 13, &s); // signature_algorithms (ML-DSA codepoints first; informational only)
    ext(&mut exts, 45, &[1, 1]); // psk_key_exchange_modes: psk_dhe_ke (some stacks require it)
    let mut body = vec![0x03, 0x03];
    body.extend_from_slice(&seed[..32]);
    body.push(32);
    body.extend_from_slice(&Sha256::digest(seed)[..32]);
    body.extend_from_slice(&[0, 6, 0x13, 0x01, 0x13, 0x02, 0x13, 0x03]);
    body.extend_from_slice(&[1, 0]);
    put16(&mut body, exts.len());
    body.extend_from_slice(&exts);
    let mut hs = vec![1];
    hs.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    hs.extend_from_slice(&body);
    let mut rec = vec![0x16, 0x03, 0x01];
    put16(&mut rec, hs.len());
    rec.extend_from_slice(&hs);
    rec
}

#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum TlsOutcome {
    /// HelloRetryRequest naming the group the server selected.
    Selected { group: u16, via: String },
    /// A TLS 1.2 ServerHello: a classical session is being established.
    Tls12 { cipher_suite: u16 },
    Alert { level: u8, description: u8 },
    Closed,
    Malformed { reason: String },
}

/// Parse the first server flight: an alert record, or a ServerHello / HelloRetryRequest.
pub fn parse_server_flight(buf: &[u8]) -> TlsOutcome {
    let bad = |r: &str| TlsOutcome::Malformed { reason: r.into() };
    if buf.is_empty() {
        return TlsOutcome::Closed;
    }
    if buf.len() < 5 {
        return bad("short record header");
    }
    let (typ, len) = (buf[0], u16::from_be_bytes([buf[3], buf[4]]) as usize);
    let Some(rec) = buf.get(5..5 + len) else { return bad("truncated record") };
    match typ {
        0x15 if rec.len() >= 2 => TlsOutcome::Alert { level: rec[0], description: rec[1] },
        0x16 => {
            if rec.len() < 4 || rec[0] != 2 {
                return bad("first handshake message is not ServerHello");
            }
            let mut i = 4 + 2; // msg header + legacy_version
            let Some(random) = rec.get(i..i + 32) else { return bad("no random") };
            let hrr = random == HRR_RANDOM;
            i += 32;
            let legacy = u16::from_be_bytes([rec[4], rec[5]]);
            let Some(&sid) = rec.get(i) else { return bad("no session id") };
            i += 1 + sid as usize;
            let Some(cs) = rec.get(i..i + 2) else { return bad("no cipher suite") };
            let cipher_suite = u16::from_be_bytes([cs[0], cs[1]]);
            i += 3; // cipher suite, compression
            let Some(el) = rec.get(i..i + 2) else {
                return if legacy == 0x0303 && !hrr { TlsOutcome::Tls12 { cipher_suite } } else { bad("no extensions") };
            };
            let end = i + 2 + u16::from_be_bytes([el[0], el[1]]) as usize;
            i += 2;
            while i + 4 <= end.min(rec.len()) {
                let t = u16::from_be_bytes([rec[i], rec[i + 1]]);
                let l = u16::from_be_bytes([rec[i + 2], rec[i + 3]]) as usize;
                let Some(d) = rec.get(i + 4..i + 4 + l) else { return bad("truncated extension") };
                if t == 51 && d.len() >= 2 {
                    return TlsOutcome::Selected {
                        group: u16::from_be_bytes([d[0], d[1]]),
                        via: if hrr { "hello_retry_request" } else { "server_hello" }.into(),
                    };
                }
                i += 4 + l;
            }
            if legacy == 0x0303 && !hrr {
                // No key_share: not TLS 1.3 (RFC 8446 requires it), so this is a TLS 1.2 (or older) session.
                return TlsOutcome::Tls12 { cipher_suite };
            }
            bad("ServerHello without key_share")
        }
        _ => bad("unexpected record type"),
    }
}

pub fn tls_exchange<S: Read + Write>(s: &mut S, groups: &[u16], sni: Option<&str>) -> (TlsOutcome, String) {
    tls_send(s, &client_hello(groups, sni))
}

pub fn tls_send<S: Read + Write>(s: &mut S, hello: &[u8]) -> (TlsOutcome, String) {
    if s.write_all(hello).is_err() {
        return (TlsOutcome::Closed, sha256_hex(b""));
    }
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    // Read until one full record is buffered (or the peer closes / times out).
    loop {
        if buf.len() >= 5 && buf.len() >= 5 + u16::from_be_bytes([buf[3], buf[4]]) as usize {
            break;
        }
        match s.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
        if buf.len() > 1 << 16 {
            break;
        }
    }
    let rec_end = if buf.len() >= 5 { (5 + u16::from_be_bytes([buf[3], buf[4]]) as usize).min(buf.len()) } else { buf.len() };
    (parse_server_flight(&buf[..rec_end]), sha256_hex(&buf[..rec_end]))
}

// ---------------------------------------------------------------------------------------------------------------
// SSH

#[derive(Serialize, Debug, Clone, PartialEq, Eq)]
pub struct KexInit {
    pub kex: Vec<String>,
    pub host_key: Vec<String>,
}

fn name_list(p: &[u8], i: &mut usize) -> Option<Vec<String>> {
    let l = u32::from_be_bytes(p.get(*i..*i + 4)?.try_into().ok()?) as usize;
    let s = std::str::from_utf8(p.get(*i + 4..*i + 4 + l)?).ok()?;
    *i += 4 + l;
    Some(if s.is_empty() { vec![] } else { s.split(',').map(String::from).collect() })
}

/// Parse an unencrypted SSH binary packet carrying SSH_MSG_KEXINIT.
pub fn parse_kexinit(pkt: &[u8]) -> Option<KexInit> {
    let plen = u32::from_be_bytes(pkt.get(0..4)?.try_into().ok()?) as usize;
    let pad = *pkt.get(4)? as usize;
    let payload = pkt.get(5..4 + plen - pad)?;
    if *payload.first()? != 20 {
        return None;
    }
    let mut i = 1 + 16;
    let kex = name_list(payload, &mut i)?;
    let host_key = name_list(payload, &mut i)?;
    Some(KexInit { kex, host_key })
}

/// RFC 4253 7.1: the first algorithm on the client's list that the server also supports.
pub fn negotiate<'a>(client: &[&'a str], server: &[String]) -> Option<&'a str> {
    client.iter().copied().find(|c| server.iter().any(|s| s == c))
}

pub fn ssh_read_kexinit<S: Read + Write>(s: &mut S) -> Result<(String, KexInit, String), String> {
    s.write_all(b"SSH-2.0-aegis_probe_0.1\r\n").map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let banner_end = loop {
        if let Some(p) = buf.windows(2).position(|w| w == b"\r\n").or_else(|| buf.iter().position(|&b| b == b'\n')) {
            let line = String::from_utf8_lossy(&buf[..p]).to_string();
            let skip = if buf.get(p) == Some(&b'\r') { p + 2 } else { p + 1 };
            if line.starts_with("SSH-") {
                break (line, skip);
            }
            buf.drain(..skip);
            continue;
        }
        let n = s.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 || buf.len() > 1 << 16 {
            return Err("no SSH banner".into());
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let (banner, skip) = banner_end;
    buf.drain(..skip);
    loop {
        if buf.len() >= 4 {
            let need = 4 + u32::from_be_bytes(buf[0..4].try_into().unwrap()) as usize;
            if need > 1 << 18 {
                return Err("oversized packet".into());
            }
            if buf.len() >= need {
                let pkt = &buf[..need];
                let k = parse_kexinit(pkt).ok_or("first packet is not KEXINIT")?;
                return Ok((banner, k, sha256_hex(pkt)));
            }
        }
        let n = s.read(&mut chunk).map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("connection closed before KEXINIT".into());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    struct Duplex {
        input: Cursor<Vec<u8>>,
        pub out: Vec<u8>,
    }
    impl Read for Duplex {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            self.input.read(b)
        }
    }
    impl Write for Duplex {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.out.extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    pub fn hrr(group: u16) -> Vec<u8> {
        let mut b = vec![0x03, 0x03];
        b.extend_from_slice(&HRR_RANDOM);
        b.push(0);
        b.extend_from_slice(&[0x13, 0x01, 0]);
        let exts = [0x00, 0x2b, 0, 2, 3, 4, 0x00, 0x33, 0, 2, (group >> 8) as u8, group as u8];
        b.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        b.extend_from_slice(&exts);
        let mut hs = vec![2, 0, 0, b.len() as u8];
        hs.extend(b);
        let mut r = vec![0x16, 3, 3, 0, hs.len() as u8];
        r.extend(hs);
        r
    }

    #[test]
    fn client_hello_is_reproducible_and_offers_only_the_given_groups() {
        let a = client_hello(&[0x11ec], Some("example.test"));
        assert_eq!(a, client_hello(&[0x11ec], Some("example.test")));
        assert_ne!(a, client_hello(&[0x001d], Some("example.test")));
        let g = a.windows(6).any(|w| w == [0x00, 0x0a, 0x00, 0x04, 0x00, 0x02]);
        assert!(g, "supported_groups carries exactly one group");
        assert!(a.windows(6).any(|w| w == [0x00, 0x33, 0x00, 0x02, 0x00, 0x00]), "empty key_share");
        assert_eq!(u16::from_be_bytes([a[3], a[4]]) as usize, a.len() - 5);
    }

    #[test]
    fn parses_hrr_alert_close_and_garbage() {
        assert_eq!(parse_server_flight(&hrr(0x11ec)), TlsOutcome::Selected { group: 0x11ec, via: "hello_retry_request".into() });
        assert_eq!(parse_server_flight(&[0x15, 3, 3, 0, 2, 2, 40]), TlsOutcome::Alert { level: 2, description: 40 });
        assert_eq!(parse_server_flight(&[]), TlsOutcome::Closed);
        assert!(matches!(parse_server_flight(b"HTTP/1.1 400"), TlsOutcome::Malformed { .. }));
        // TLS 1.2 ServerHello: version 0x0303, normal random, no extensions block.
        let mut b = vec![0x03, 0x03];
        b.extend_from_slice(&[9u8; 32]);
        b.extend_from_slice(&[0, 0xc0, 0x2f, 0]);
        let mut hs = vec![2, 0, 0, b.len() as u8];
        hs.extend(b);
        let mut r = vec![0x16, 3, 3, 0, hs.len() as u8];
        r.extend(hs);
        assert_eq!(parse_server_flight(&r), TlsOutcome::Tls12 { cipher_suite: 0xc02f });
        let h12 = client_hello_tls12(None);
        assert_eq!(u16::from_be_bytes([h12[3], h12[4]]) as usize, h12.len() - 5);
        let mut d = Duplex { input: Cursor::new(hrr(0x001d)), out: vec![] };
        let (o, h) = tls_exchange(&mut d, &[0x001d], None);
        assert_eq!(o, TlsOutcome::Selected { group: 0x001d, via: "hello_retry_request".into() });
        assert_eq!(h.len(), 64);
    }

    pub fn kexinit_packet(kex: &str, hk: &str) -> Vec<u8> {
        let mut p = vec![20];
        p.extend_from_slice(&[7u8; 16]);
        for l in [kex, hk, "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""] {
            p.extend_from_slice(&(l.len() as u32).to_be_bytes());
            p.extend_from_slice(l.as_bytes());
        }
        p.extend_from_slice(&[0, 0, 0, 0, 0]);
        let pad = 8 - ((p.len() + 5) % 8) + 4;
        let mut pkt = ((p.len() + pad + 1) as u32).to_be_bytes().to_vec();
        pkt.push(pad as u8);
        pkt.extend(p);
        pkt.extend(vec![0u8; pad]);
        pkt
    }

    #[test]
    fn ssh_kexinit_and_rfc4253_negotiation() {
        let mut wire = b"a pre-banner line\r\nSSH-2.0-OpenSSH_10.0\r\n".to_vec();
        wire.extend(kexinit_packet("mlkem768x25519-sha256,curve25519-sha256", "ssh-ed25519,rsa-sha2-512"));
        let mut d = Duplex { input: Cursor::new(wire), out: vec![] };
        let (banner, k, _) = ssh_read_kexinit(&mut d).unwrap();
        assert_eq!(banner, "SSH-2.0-OpenSSH_10.0");
        assert!(d.out.starts_with(b"SSH-2.0-aegis_probe"));
        assert_eq!(negotiate(&["sntrup761x25519-sha512", "mlkem768x25519-sha256"], &k.kex), Some("mlkem768x25519-sha256"));
        assert_eq!(negotiate(&["curve25519-sha256"], &k.kex), Some("curve25519-sha256"));
        assert_eq!(negotiate(&["ecdh-sha2-nistp256"], &k.kex), None);
        assert_eq!(negotiate(SSH_HOSTKEYS, &k.host_key), Some("ssh-ed25519"));
        assert!(ssh_pseudo("ext-info-s") && ssh_pseudo("kex-strict-s-v00@openssh.com") && !ssh_pseudo("curve25519-sha256"));
    }
}
