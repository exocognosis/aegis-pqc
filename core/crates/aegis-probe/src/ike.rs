//! IKEv2 / IKEv1 negotiated-mode probe (ADR 0001, Phase 2b). No crypto library: messages are built from constants.
//!
//! IKEv2 (RFC 7296, RFC 9370): send IKE_SA_INIT whose KE payload names a group the SA payload does NOT offer
//! (MODP-768, never offered). A responder that accepts a proposal must answer INVALID_KE_PAYLOAD naming the Type-4
//! group it selected (RFC 7296 1.2/1.3) - the IKE analogue of a TLS HelloRetryRequest. When the proposals that carry
//! that group also carry RFC 9370 additional key exchanges (Transform Types 6-12), a second IKE_SA_INIT sends a
//! structurally valid PUBLIC value for the group (curve generator, X25519 u=9, X448 u=5, MODP g=2, all-zero ML-KEM
//! encapsulation key) so the responder returns its SA payload, which lists the selected ADDKE transforms. The probe
//! stops there: no IKE_INTERMEDIATE, no IKE_AUTH, no SA is ever established, and no secret is ever derived.
//! Fail closed: only an explicit NO_PROPOSAL_CHOSEN counts as a refusal; silence, ICMP errors, any other error
//! notify, or a reply that does not parse is an error (exit 2), never "refused".
//!
//! IKEv1 (RFC 2409): send Main Mode message 1 with classical-only proposals (IKEv1 has no PQC key exchange). An SA
//! reply means classical fallback is enabled; an explicit NO-PROPOSAL-CHOSEN notify means it is refused; silence is
//! reported as "not observed", never as refused.
//!
//! Limit: IKEv2 authenticates in the encrypted IKE_AUTH exchange, so the authentication mode is NOT observed.

use serde::Serialize;
use sha2::{Digest, Sha256};

/// IKEv2 Transform Type 4 (Key Exchange Method) classical IDs (IANA).
pub const IKE_CLASSICAL: &[(u16, &str)] = &[
    (31, "curve25519"),
    (32, "curve448"),
    (19, "ecp256"),
    (20, "ecp384"),
    (21, "ecp521"),
    (14, "modp2048"),
    (15, "modp3072"),
    (16, "modp4096"),
    (17, "modp6144"),
    (18, "modp8192"),
    (2, "modp1024"),
    (5, "modp1536"),
    (22, "modp1024s160"),
    (23, "modp2048s224"),
    (24, "modp2048s256"),
    (25, "ecp192"),
    (26, "ecp224"),
    (27, "ecp224bp"),
    (28, "ecp256bp"),
    (29, "ecp384bp"),
    (30, "ecp512bp"),
    (1, "modp768"),
];

/// The KE group named in the first IKE_SA_INIT: one the SA payload does not offer, so any acceptance must come back
/// as INVALID_KE_PAYLOAD. MODP-768 when the suite does not offer it, else a private-use ID (RFC 7296 3.3.2).
pub fn dummy_group(props: &[Proposal]) -> u16 {
    if props.iter().any(|p| p.ke.contains(&1)) { 1024 } else { 1 }
}

const ENCR: u8 = 1;
const PRF: u8 = 2;
const INTEG: u8 = 3;
const KE: u8 = 4;
const ADDKE1: u8 = 6;
const PL_SA: u8 = 33;
const PL_KE: u8 = 34;
const PL_NONCE: u8 = 40;
const PL_NOTIFY: u8 = 41;
const N_NO_PROPOSAL_CHOSEN: u16 = 14;
const N_INVALID_KE_PAYLOAD: u16 = 17;
const N_COOKIE: u16 = 16390;
const N_INTERMEDIATE_EXCHANGE_SUPPORTED: u16 = 16438;

const P256_G: &str = "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5";
const P384_G: &str = "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab73617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f";
const P521_G: &str = "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650";

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap_or(0)).collect()
}

/// A structurally valid, publicly known KE value for `group` (never a secret; the exchange is never completed).
/// `mlkem_len` maps an ML-KEM Transform ID to its encapsulation-key length (from the matrix).
pub fn canonical_ke(group: u16, mlkem_len: impl Fn(u16) -> Option<usize>) -> Option<Vec<u8>> {
    let modp = |bytes: usize| {
        let mut v = vec![0u8; bytes];
        v[bytes - 1] = 2;
        v
    };
    Some(match group {
        31 => {
            let mut v = vec![0u8; 32];
            v[0] = 9;
            v
        }
        32 => {
            let mut v = vec![0u8; 56];
            v[0] = 5;
            v
        }
        19 => unhex(P256_G),
        20 => unhex(P384_G),
        21 => unhex(P521_G),
        2 => modp(128),
        5 => modp(192),
        14 => modp(256),
        15 => modp(384),
        16 => modp(512),
        17 => modp(768),
        18 => modp(1024),
        g => vec![0u8; mlkem_len(g)?],
    })
}

#[derive(Clone, Debug)]
pub struct Proposal {
    pub aead: bool,
    pub ke: Vec<u16>,
    pub addke1: Vec<u16>,
}

fn transform(out: &mut Vec<u8>, more: bool, ty: u8, id: u16, keylen: Option<u16>) {
    let len: u16 = if keylen.is_some() { 12 } else { 8 };
    out.extend_from_slice(&[if more { 3 } else { 0 }, 0]);
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(&[ty, 0]);
    out.extend_from_slice(&id.to_be_bytes());
    if let Some(k) = keylen {
        out.extend_from_slice(&0x800eu16.to_be_bytes());
        out.extend_from_slice(&k.to_be_bytes());
    }
}

fn proposal_bytes(num: u8, last: bool, p: &Proposal) -> Vec<u8> {
    // The same broad non-KE set in every suite, so a refusal is about key exchange, not ciphers. Legacy transforms
    // are included on purpose: a responder that keeps a 3DES/MD5 classical proposal for old peers must be caught.
    let mut t: Vec<(u8, u16, Option<u16>)> = Vec::new();
    if p.aead {
        // AES-GCM-16/12/8, AES-CCM-16/12/8 (256/192/128), ChaCha20-Poly1305.
        for id in [20u16, 19, 18, 16, 15, 14] {
            t.extend([256u16, 192, 128].map(|k| (ENCR, id, Some(k))));
        }
        t.push((ENCR, 28, None));
    } else {
        // AES-CBC, AES-CTR (256/192/128), 3DES.
        for id in [12u16, 13] {
            t.extend([256u16, 192, 128].map(|k| (ENCR, id, Some(k))));
        }
        t.push((ENCR, 3, None));
    }
    // PRF: HMAC-SHA2-256/384/512, HMAC-SHA1, HMAC-MD5, AES128-XCBC, AES128-CMAC.
    t.extend([5u16, 6, 7, 2, 1, 4, 8].map(|id| (PRF, id, None)));
    if !p.aead {
        // INTEG: HMAC-SHA2-256-128/384-192/512-256, HMAC-SHA1-96, HMAC-MD5-96, AES-XCBC-96, AES-CMAC-96.
        t.extend([12u16, 13, 14, 2, 1, 5, 8].map(|id| (INTEG, id, None)));
    }
    t.extend(p.ke.iter().map(|g| (KE, *g, None)));
    t.extend(p.addke1.iter().map(|g| (ADDKE1, *g, None)));
    let mut body = Vec::new();
    for (i, (ty, id, kl)) in t.iter().enumerate() {
        transform(&mut body, i + 1 < t.len(), *ty, *id, *kl);
    }
    let mut out = vec![if last { 0 } else { 2 }, 0];
    out.extend_from_slice(&((8 + body.len()) as u16).to_be_bytes());
    out.extend_from_slice(&[num, 1, 0, t.len() as u8]);
    out.extend(body);
    out
}

fn payload(out: &mut Vec<u8>, next: u8, body: &[u8]) {
    out.extend_from_slice(&[next, 0]);
    out.extend_from_slice(&((4 + body.len()) as u16).to_be_bytes());
    out.extend_from_slice(body);
}

fn notify_body(ty: u16, data: &[u8]) -> Vec<u8> {
    let mut b = vec![0, 0];
    b.extend_from_slice(&ty.to_be_bytes());
    b.extend_from_slice(data);
    b
}

/// Deterministic IKEv2 IKE_SA_INIT request.
pub fn ike_sa_init(spi: [u8; 8], nonce: &[u8], props: &[Proposal], ke_group: u16, ke_data: &[u8],
                   cookie: Option<&[u8]>) -> Vec<u8> {
    let mut sa = Vec::new();
    for (i, p) in props.iter().enumerate() {
        sa.extend(proposal_bytes((i + 1) as u8, i + 1 == props.len(), p));
    }
    let mut ke = ke_group.to_be_bytes().to_vec();
    ke.extend_from_slice(&[0, 0]);
    ke.extend_from_slice(ke_data);
    let addke = props.iter().any(|p| !p.addke1.is_empty());
    let mut pls: Vec<(u8, Vec<u8>)> = Vec::new();
    if let Some(c) = cookie {
        pls.push((PL_NOTIFY, notify_body(N_COOKIE, c)));
    }
    pls.push((PL_SA, sa));
    pls.push((PL_KE, ke));
    pls.push((PL_NONCE, nonce.to_vec()));
    if addke {
        pls.push((PL_NOTIFY, notify_body(N_INTERMEDIATE_EXCHANGE_SUPPORTED, &[])));
    }
    let mut body = Vec::new();
    for (i, (_, b)) in pls.iter().enumerate() {
        payload(&mut body, pls.get(i + 1).map(|x| x.0).unwrap_or(0), b);
    }
    let mut m = spi.to_vec();
    m.extend_from_slice(&[0u8; 8]);
    m.extend_from_slice(&[pls[0].0, 0x20, 34, 0x08, 0, 0, 0, 0]);
    m.extend_from_slice(&((28 + body.len()) as u32).to_be_bytes());
    m.extend(body);
    m
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IkeReply {
    /// Full IKE_SA_INIT response: the selected proposal's transforms.
    Selected { ke: u16, addke: Vec<u16>, transforms: Vec<(u8, u16)> },
    InvalidKe { group: u16 },
    NoProposalChosen,
    Cookie { #[serde(skip)] data: Vec<u8> },
    ErrorNotify { code: u16 },
    Malformed { reason: String },
}

struct Pl<'a> {
    ty: u8,
    body: &'a [u8],
}

fn walk(first: u8, mut b: &[u8]) -> Result<Vec<Pl<'_>>, String> {
    let (mut ty, mut v) = (first, Vec::new());
    while ty != 0 {
        if b.len() < 4 {
            return Err("truncated payload header".into());
        }
        let len = u16::from_be_bytes([b[2], b[3]]) as usize;
        if len < 4 || len > b.len() {
            return Err(format!("payload length {len} out of range"));
        }
        v.push(Pl { ty, body: &b[4..len] });
        ty = b[0];
        b = &b[len..];
    }
    Ok(v)
}

fn parse_sa(sa: &[u8]) -> Result<Vec<(u8, u16)>, String> {
    if sa.len() < 8 {
        return Err("short SA".into());
    }
    let plen = u16::from_be_bytes([sa[2], sa[3]]) as usize;
    if sa[0] != 0 || plen != sa.len() {
        return Err("responder SA must carry exactly one proposal".into());
    }
    let (spi, n) = (sa[6] as usize, sa[7] as usize);
    let mut b = sa.get(8 + spi..).ok_or("short proposal")?;
    let mut out = Vec::new();
    for _ in 0..n {
        if b.len() < 8 {
            return Err("truncated transform".into());
        }
        let tlen = u16::from_be_bytes([b[2], b[3]]) as usize;
        if tlen < 8 || tlen > b.len() {
            return Err("transform length out of range".into());
        }
        out.push((b[4], u16::from_be_bytes([b[6], b[7]])));
        b = &b[tlen..];
    }
    Ok(out)
}

/// Parse an IKEv2 IKE_SA_INIT response addressed to `spi`.
pub fn parse_ike_reply(m: &[u8], spi: &[u8; 8]) -> IkeReply {
    let bad = |r: &str| IkeReply::Malformed { reason: r.to_string() };
    if m.len() < 28 {
        return bad("shorter than an IKE header");
    }
    if &m[..8] != spi {
        return bad("initiator SPI does not match");
    }
    if m[17] != 0x20 || m[18] != 34 || m[19] & 0x20 == 0 {
        return bad("not an IKEv2 IKE_SA_INIT response");
    }
    let len = u32::from_be_bytes([m[24], m[25], m[26], m[27]]) as usize;
    if len != m.len() {
        return bad("IKE length does not match datagram");
    }
    let pls = match walk(m[16], &m[28..]) {
        Ok(p) => p,
        Err(e) => return IkeReply::Malformed { reason: e },
    };
    for p in pls.iter().filter(|p| p.ty == PL_NOTIFY) {
        if p.body.len() < 4 {
            return bad("short notify");
        }
        let spi_len = p.body[1] as usize;
        let ty = u16::from_be_bytes([p.body[2], p.body[3]]);
        let data = p.body.get(4 + spi_len..).unwrap_or(&[]);
        match ty {
            N_NO_PROPOSAL_CHOSEN => return IkeReply::NoProposalChosen,
            N_INVALID_KE_PAYLOAD if data.len() == 2 => {
                return IkeReply::InvalidKe { group: u16::from_be_bytes([data[0], data[1]]) }
            }
            N_COOKIE => return IkeReply::Cookie { data: data.to_vec() },
            t if t < 16384 => return IkeReply::ErrorNotify { code: t },
            _ => {}
        }
    }
    let Some(sa) = pls.iter().find(|p| p.ty == PL_SA) else { return bad("no SA payload and no error notify") };
    match parse_sa(sa.body) {
        Ok(t) => {
            let kes: Vec<u16> = t.iter().filter(|(ty, _)| *ty == KE).map(|x| x.1).collect();
            if kes.len() != 1 {
                return bad("selected proposal must carry exactly one Transform Type 4");
            }
            let addke = t.iter().filter(|(ty, id)| (6..=12).contains(ty) && *id != 0).map(|x| x.1).collect();
            IkeReply::Selected { ke: kes[0], addke, transforms: t }
        }
        Err(e) => IkeReply::Malformed { reason: e },
    }
}

/// One datagram round trip. Implementations retransmit on a fixed schedule and return Err on silence or ICMP error.
pub trait Datagram {
    fn round_trip(&mut self, req: &[u8], spi: &[u8; 8]) -> Result<Vec<u8>, String>;
}

#[derive(Serialize, Clone, Debug)]
pub struct Round {
    pub ke_sent: u16,
    pub cookie: bool,
    pub reply: IkeReply,
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IkeResult {
    /// The selection, complete. `addke` is empty when none was negotiated.
    Selected { ke: u16, addke: Vec<u16> },
    /// Type-4 group known, ADDKE selection not observable (no public value encodable for that group).
    KeOnly { ke: u16 },
    Refused,
    Error { reason: String },
}

fn seed(label: &str) -> [u8; 32] {
    Sha256::digest(format!("aegis-probe ike {label}").as_bytes()).into()
}

/// Run one IKEv2 suite. Returns the rounds, the result and the SHA-256 of every request sent (the replies carry the
/// responder's own randomness, so they are recorded parsed, not hashed).
pub fn ike_suite(t: &mut impl Datagram, label: &str, props: &[Proposal], mlkem_len: &dyn Fn(u16) -> Option<usize>)
    -> (Vec<Round>, IkeResult, String) {
    let s = seed(label);
    let spi: [u8; 8] = s[..8].try_into().unwrap_or([1; 8]);
    let nonce = &s[..32];
    let mut rounds = Vec::new();
    let mut sent = Vec::new();
    let dummy = dummy_group(props);
    let (mut group, mut data) = (dummy, vec![0u8; 96]);
    let mut cookie: Option<Vec<u8>> = None;
    let mut cookies = 0;
    let result = loop {
        let req = ike_sa_init(spi, nonce, props, group, &data, cookie.as_deref());
        sent.extend_from_slice(&req);
        let reply = match t.round_trip(&req, &spi) {
            Ok(r) => parse_ike_reply(&r, &spi),
            Err(e) => {
                break IkeResult::Error { reason: format!("no IKEv2 reply ({e}); silence is never read as refusal") }
            }
        };
        rounds.push(Round { ke_sent: group, cookie: cookie.is_some(), reply: reply.clone() });
        match reply {
            IkeReply::Cookie { data: c } if cookies < 2 => {
                cookies += 1;
                cookie = Some(c);
            }
            IkeReply::Cookie { .. } => break IkeResult::Error { reason: "responder keeps demanding a COOKIE".into() },
            IkeReply::NoProposalChosen => break IkeResult::Refused,
            IkeReply::ErrorNotify { code } => break IkeResult::Error { reason: format!("error notify {code}") },
            IkeReply::Malformed { reason } => break IkeResult::Error { reason },
            IkeReply::Selected { ke, addke, .. } => break IkeResult::Selected { ke, addke },
            IkeReply::InvalidKe { group: g } => {
                if group != dummy {
                    break IkeResult::Error {
                        reason: format!("responder rejected the KE it selected ({group}), now asks for {g}"),
                    };
                }
                if !props.iter().any(|p| p.ke.contains(&g) && !p.addke1.is_empty()) {
                    break IkeResult::Selected { ke: g, addke: vec![] };
                }
                match canonical_ke(g, mlkem_len) {
                    Some(d) => {
                        group = g;
                        data = d;
                    }
                    None => break IkeResult::KeOnly { ke: g },
                }
            }
        }
    };
    (rounds, result, format!("{:x}", Sha256::digest(&sent)))
}

// ---------------------------------------------------------------------------------------------------------- IKEv1

/// IKEv1 Main Mode offers, split into messages of at most 64 transforms each. Every IKEv1 key exchange is classical.
/// Coverage: AES-256/128/192, 3DES x SHA2-256/384/512, SHA1, MD5 x PSK, RSA-sig, XAUTH-PSK, XAUTH-RSA x MODP-768..4096
/// and ECP-256/384/521. Offers are bounded per message to keep each Main Mode datagram a conventional size.
pub fn ikev1_offers() -> Vec<Vec<Vec<(u16, u16)>>> {
    let mut all: Vec<Vec<(u16, u16)>> = Vec::new();
    for grp in [14u16, 2, 5, 15, 16, 19, 20, 21, 1] {
        for (enc, kl) in [(7u16, Some(256u16)), (7, Some(128)), (7, Some(192)), (5, None)] {
            for hash in [4u16, 2, 5, 6, 1] {
                for auth in [1u16, 3, 65001, 65005] {
                    let mut a = vec![(1, enc)];
                    if let Some(k) = kl {
                        a.push((14, k));
                    }
                    a.extend([(2, hash), (3, auth), (4, grp), (11, 1), (12, 28800)]);
                    all.push(a);
                }
            }
        }
    }
    all.chunks(64).map(|c| c.to_vec()).collect()
}

/// IKEv1 Main Mode message 1 carrying one proposal with the given transforms (at most 64).
pub fn ikev1_main_mode(spi: [u8; 8], tr: &[Vec<(u16, u16)>]) -> Vec<u8> {
    let n = tr.len().min(64);
    let mut tbody = Vec::new();
    for (i, attrs) in tr.iter().take(n).enumerate() {
        let mut a = Vec::new();
        for (ty, v) in attrs {
            a.extend_from_slice(&(0x8000 | ty).to_be_bytes());
            a.extend_from_slice(&v.to_be_bytes());
        }
        tbody.extend_from_slice(&[if i + 1 < n { 3 } else { 0 }, 0]);
        tbody.extend_from_slice(&((8 + a.len()) as u16).to_be_bytes());
        tbody.extend_from_slice(&[(i + 1) as u8, 1, 0, 0]);
        tbody.extend(a);
    }
    let mut prop = vec![0, 0];
    prop.extend_from_slice(&((8 + tbody.len()) as u16).to_be_bytes());
    prop.extend_from_slice(&[1, 1, 0, n as u8]);
    prop.extend(tbody);
    let mut sa = vec![0, 0, 0, 1, 0, 0, 0, 1];
    sa.extend(prop);
    let mut body = Vec::new();
    payload(&mut body, 0, &sa);
    let mut m = spi.to_vec();
    m.extend_from_slice(&[0u8; 8]);
    m.extend_from_slice(&[1, 0x10, 2, 0, 0, 0, 0, 0]);
    m.extend_from_slice(&((28 + body.len()) as u32).to_be_bytes());
    m.extend(body);
    m
}

#[derive(Serialize, Clone, Debug, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Ikev1Result {
    /// The responder selected a Main Mode proposal: the group it chose (attribute 4).
    Accepted { group: Option<u16> },
    Refused,
    /// No reply, or a notify other than NO-PROPOSAL-CHOSEN: IKEv1 status unknown.
    NotObserved { reason: String },
}

pub fn parse_ikev1_reply(m: &[u8], spi: &[u8; 8]) -> Ikev1Result {
    let no = |r: &str| Ikev1Result::NotObserved { reason: r.to_string() };
    if m.len() < 28 || &m[..8] != spi || m[17] >> 4 != 1 {
        return no("reply is not an IKEv1 message for this probe");
    }
    let pls = match walk(m[16], &m[28..]) {
        Ok(p) => p,
        Err(e) => return Ikev1Result::NotObserved { reason: e },
    };
    if let Some(sa) = pls.iter().find(|p| p.ty == 1) {
        // DOI(4) Situation(4) Proposal(8+) Transform(8+) attrs
        let group = sa.body.get(16..).and_then(|p| p.get(8..)).and_then(|attrs| {
            attrs.chunks(4).find(|c| c.len() == 4 && u16::from_be_bytes([c[0], c[1]]) == 0x8004)
                .map(|c| u16::from_be_bytes([c[2], c[3]]))
        });
        return Ikev1Result::Accepted { group };
    }
    if let Some(n) = pls.iter().find(|p| p.ty == 11) {
        let ty = n.body.get(6..8).map(|b| u16::from_be_bytes([b[0], b[1]]));
        return if ty == Some(14) { Ikev1Result::Refused } else { no(&format!("IKEv1 notify {ty:?}")) };
    }
    no("IKEv1 reply without SA or notify")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mlkem(id: u16) -> Option<usize> {
        match id {
            35 => Some(800),
            36 => Some(1184),
            37 => Some(1568),
            _ => None,
        }
    }

    fn resp_header(spi: &[u8; 8], first: u8, body: &[u8]) -> Vec<u8> {
        let mut m = spi.to_vec();
        m.extend_from_slice(&[7u8; 8]);
        m.extend_from_slice(&[first, 0x20, 34, 0x20, 0, 0, 0, 0]);
        m.extend_from_slice(&((28 + body.len()) as u32).to_be_bytes());
        m.extend_from_slice(body);
        m
    }

    fn notify(spi: &[u8; 8], ty: u16, data: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        payload(&mut b, 0, &notify_body(ty, data));
        resp_header(spi, PL_NOTIFY, &b)
    }

    fn sa_reply(spi: &[u8; 8], ke: u16, addke: Option<u16>) -> Vec<u8> {
        let prop = proposal_bytes(1, true, &Proposal { aead: true, ke: vec![ke], addke1: addke.into_iter().collect() });
        let mut b = Vec::new();
        payload(&mut b, 0, &prop);
        resp_header(spi, PL_SA, &b)
    }

    /// Scripted responder: answers each request by inspecting the KE group it carries.
    struct Mock<F: FnMut(u16, &[u8; 8]) -> Result<Vec<u8>, String>>(F, Vec<u16>);
    impl<F: FnMut(u16, &[u8; 8]) -> Result<Vec<u8>, String>> Datagram for Mock<F> {
        fn round_trip(&mut self, req: &[u8], spi: &[u8; 8]) -> Result<Vec<u8>, String> {
            let pls = walk(req[16], &req[28..]).unwrap();
            let ke = pls.iter().find(|p| p.ty == PL_KE).unwrap();
            let g = u16::from_be_bytes([ke.body[0], ke.body[1]]);
            self.1.push(g);
            (self.0)(g, spi)
        }
    }

    #[test]
    fn dummy_group_is_never_offered() {
        assert_eq!(dummy_group(&hybrid()), 1);
        let c = vec![Proposal { aead: true, ke: IKE_CLASSICAL.iter().map(|x| x.0).collect(), addke1: vec![] }];
        assert_eq!(dummy_group(&c), 1024);
        let req = ike_sa_init([1; 8], &[2; 32], &c, 1024, &[0; 96], None);
        assert!(req.len() < 1400, "classical offer stays in one unfragmented datagram");
    }

    fn hybrid() -> Vec<Proposal> {
        vec![Proposal { aead: true, ke: vec![36], addke1: vec![] },
             Proposal { aead: true, ke: vec![31, 20], addke1: vec![37, 36] }]
    }

    #[test]
    fn request_is_deterministic_and_well_formed() {
        let a = ike_sa_init([1; 8], &[2; 32], &hybrid(), 1, &[0; 96], None);
        assert_eq!(a, ike_sa_init([1; 8], &[2; 32], &hybrid(), 1, &[0; 96], None));
        assert_eq!(u32::from_be_bytes([a[24], a[25], a[26], a[27]]) as usize, a.len());
        let pls = walk(a[16], &a[28..]).unwrap();
        assert_eq!(pls.iter().map(|p| p.ty).collect::<Vec<_>>(), vec![PL_SA, PL_KE, PL_NONCE, PL_NOTIFY]);
        let c = ike_sa_init([1; 8], &[2; 32], &hybrid(), 31, &[9; 32], Some(b"ck"));
        assert_eq!(walk(c[16], &c[28..]).unwrap()[0].ty, PL_NOTIFY, "COOKIE must be the first payload");
    }

    #[test]
    fn invalid_ke_then_sa_reveals_addke() {
        let mut m = Mock(|g, spi| Ok(if g == 1 { notify(spi, 17, &20u16.to_be_bytes()) } else {
            sa_reply(spi, 20, Some(37)) }), vec![]);
        let (rounds, r, _) = ike_suite(&mut m, "t", &hybrid(), &mlkem);
        assert_eq!(r, IkeResult::Selected { ke: 20, addke: vec![37] });
        assert_eq!(m.1, vec![1, 20], "second round must send the selected group");
        assert_eq!(rounds.len(), 2);
    }

    #[test]
    fn pure_mlkem_needs_one_round() {
        let mut m = Mock(|_, spi| Ok(notify(spi, 17, &36u16.to_be_bytes())), vec![]);
        let (_, r, _) = ike_suite(&mut m, "t", &hybrid(), &mlkem);
        assert_eq!(r, IkeResult::Selected { ke: 36, addke: vec![] });
        assert_eq!(m.1.len(), 1);
    }

    #[test]
    fn silence_and_unknown_notify_are_errors_not_refusals() {
        let mut m = Mock(|_, _| Err("timeout".into()), vec![]);
        assert!(matches!(ike_suite(&mut m, "t", &hybrid(), &mlkem).1, IkeResult::Error { .. }));
        let mut m = Mock(|_, spi| Ok(notify(spi, 7, &[])), vec![]);
        assert!(matches!(ike_suite(&mut m, "t", &hybrid(), &mlkem).1, IkeResult::Error { .. }));
        let mut m = Mock(|_, spi| Ok(notify(spi, 14, &[])), vec![]);
        assert_eq!(ike_suite(&mut m, "t", &hybrid(), &mlkem).1, IkeResult::Refused);
    }

    #[test]
    fn cookie_is_echoed_then_bounded() {
        let mut n = 0;
        let mut m = Mock(move |_, spi| { n += 1; Ok(if n == 1 { notify(spi, N_COOKIE, b"abc") } else {
            notify(spi, 17, &36u16.to_be_bytes()) }) }, vec![]);
        let (rounds, r, _) = ike_suite(&mut m, "t", &hybrid(), &mlkem);
        assert_eq!(r, IkeResult::Selected { ke: 36, addke: vec![] });
        assert!(rounds[1].cookie);
        let mut m = Mock(|_, spi| Ok(notify(spi, N_COOKIE, b"x")), vec![]);
        assert!(matches!(ike_suite(&mut m, "t", &hybrid(), &mlkem).1, IkeResult::Error { .. }));
    }

    #[test]
    fn reply_validation() {
        let spi = [5u8; 8];
        assert!(matches!(parse_ike_reply(&notify(&[6; 8], 14, &[]), &spi), IkeReply::Malformed { .. }));
        let mut r = notify(&spi, 14, &[]);
        r.push(0);
        assert!(matches!(parse_ike_reply(&r, &spi), IkeReply::Malformed { .. }), "length mismatch");
        assert_eq!(parse_ike_reply(&sa_reply(&spi, 31, Some(36)), &spi),
                   IkeReply::Selected { ke: 31, addke: vec![36], transforms: parse_sa(
                       &proposal_bytes(1, true, &Proposal { aead: true, ke: vec![31], addke1: vec![36] })).unwrap() });
    }

    #[test]
    fn canonical_values() {
        assert_eq!(canonical_ke(19, mlkem).unwrap().len(), 64);
        assert_eq!(canonical_ke(20, mlkem).unwrap().len(), 96);
        assert_eq!(canonical_ke(21, mlkem).unwrap().len(), 132);
        assert_eq!(canonical_ke(36, mlkem).unwrap().len(), 1184);
        assert_eq!(canonical_ke(14, mlkem).unwrap()[255], 2);
        assert!(canonical_ke(28, mlkem).is_none(), "brainpool has no encodable public value here");
    }

    #[test]
    fn ikev1_message_and_reply() {
        let offers = ikev1_offers();
        assert!(offers.iter().all(|o| o.len() <= 64), "per-message transform bound");
        assert_eq!(offers.iter().map(Vec::len).sum::<usize>(), 9 * 4 * 5 * 4);
        let m = ikev1_main_mode([3; 8], &offers[0]);
        assert_eq!(m[17], 0x10);
        assert_eq!(u32::from_be_bytes([m[24], m[25], m[26], m[27]]) as usize, m.len());
        assert_eq!(m, ikev1_main_mode([3; 8], &offers[0]));
        assert_eq!(m[28 + 4 + 8 + 7], 64);
        let mut n = vec![0, 0, 0, 1, 1, 0, 0, 14];
        let mut body = Vec::new();
        payload(&mut body, 0, &{ n.truncate(8); n.clone() });
        let mut r = [3u8; 8].to_vec();
        r.extend_from_slice(&[9; 8]);
        r.extend_from_slice(&[11, 0x10, 5, 0, 0, 0, 0, 0]);
        r.extend_from_slice(&((28 + body.len()) as u32).to_be_bytes());
        r.extend(body);
        assert_eq!(parse_ikev1_reply(&r, &[3; 8]), Ikev1Result::Refused);
        assert!(matches!(parse_ikev1_reply(&m, &[4; 8]), Ikev1Result::NotObserved { .. }));
    }
}
