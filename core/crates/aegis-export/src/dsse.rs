//! DSSE v1 signing hook (ADR 0001 Phase 4, decision P4-a). The Core never holds or uses a signing key and never
//! loads a PKCS#11 module or opens a TPM: it emits the exact pre-authentication encoding (PAE) to be signed, and
//! assembles an envelope from a detached signature produced elsewhere (an HSM through the operator's own tooling,
//! or the Python plane's ML-DSA-65 key file, labelled `software-key`). It does not verify the signature: the Core
//! has no signature implementation. Verification is `aegis.dsse.verify_detached` (Python) until Phase 1b.

use serde_json::{json, Value};

pub const MAX_PAYLOAD: usize = 64 << 20;
pub const MAX_SIG: usize = 64 << 10;

fn check_type(t: &str) -> Result<(), String> {
    let ok = !t.is_empty() && t.len() <= 200
        && t.bytes().all(|b| b.is_ascii_graphic());
    if ok { Ok(()) } else { Err(format!("payload type {t:?}: 1-200 printable ASCII characters, no spaces")) }
}

/// DSSEv1 SP LEN(type) SP type SP LEN(body) SP body (lengths in ASCII decimal).
pub fn pae(payload_type: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    check_type(payload_type)?;
    if payload.len() > MAX_PAYLOAD {
        return Err(format!("payload is {} bytes; limit {MAX_PAYLOAD}", payload.len()));
    }
    let mut out = format!("DSSEv1 {} {} {} ", payload_type.len(), payload_type, payload.len()).into_bytes();
    out.extend_from_slice(payload);
    Ok(out)
}

/// RFC 4648 base64 with padding (the DSSE JSON envelope's encoding).
pub fn b64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            s.push(if i <= c.len() { A[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    s
}

pub fn envelope(payload_type: &str, payload: &[u8], keyid: &str, sig: &[u8]) -> Result<Value, String> {
    pae(payload_type, payload)?;
    if keyid.is_empty() || keyid.len() > 256 || !keyid.bytes().all(|b| b.is_ascii_graphic()) {
        return Err("keyid: 1-256 printable ASCII characters, no spaces".into());
    }
    if sig.is_empty() || sig.len() > MAX_SIG {
        return Err(format!("signature is {} bytes; expected 1..={MAX_SIG}", sig.len()));
    }
    Ok(json!({"payloadType": payload_type, "payload": b64(payload),
              "signatures": [{"keyid": keyid, "sig": b64(sig)}]}))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pae_and_base64_known_answers() {
        // DSSE spec example shape; RFC 4648 §10 test vectors.
        assert_eq!(pae("http://example.com/HelloWorld", b"hello world").unwrap(),
                   b"DSSEv1 29 http://example.com/HelloWorld 11 hello world".to_vec());
        for (i, o) in [("", ""), ("f", "Zg=="), ("fo", "Zm8="), ("foo", "Zm9v"), ("foob", "Zm9vYg=="),
                       ("fooba", "Zm9vYmE="), ("foobar", "Zm9vYmFy")] {
            assert_eq!(b64(i.as_bytes()), o);
        }
        assert!(pae("bad type", b"").is_err());
        assert!(envelope("application/vnd.in-toto+json", b"{}", "k", b"").is_err());
        assert!(envelope("application/vnd.in-toto+json", b"{}", "has space", b"s").is_err());
    }
}
