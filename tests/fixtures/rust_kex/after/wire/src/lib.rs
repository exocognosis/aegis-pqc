//! The two handshake messages, and the digests each side attests.
use secp256k1::PublicKey;
use sha3::{Digest, Sha3_256};

#[derive(Clone, Debug)]
pub struct Hello {
    pub nonce: [u8; 32],
    pub eph_pk: PublicKey,
    pub ml_kem_pk: Vec<u8>,
    /// Stands in for a hardware quote over `hybrid_hello_binding`.
    pub evidence: [u8; 32],
}

#[derive(Clone, Debug)]
pub struct Welcome {
    pub eph_pk: PublicKey,
    pub ml_kem_ct: Vec<u8>,
    pub wrapped: Vec<u8>,
    /// Stands in for a hardware quote over `hybrid_welcome_binding`.
    pub evidence: [u8; 32],
}

pub fn hello_binding(nonce: &[u8; 32], eph_pk: &[u8; 33]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"hello-v1");
    h.update(nonce);
    h.update(eph_pk);
    h.finalize().into()
}

pub fn welcome_binding(nonce: &[u8; 32], eph_pk: &[u8; 33], wrapped: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"welcome-v1");
    h.update(nonce);
    h.update(eph_pk);
    h.update(wrapped);
    h.finalize().into()
}

/// `hello_binding` with the ML-KEM-768 key (fixed length) covered too.
pub fn hybrid_hello_binding(nonce: &[u8; 32], eph_pk: &[u8; 33], ml_kem_pk: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"hello-v2");
    h.update(nonce);
    h.update(eph_pk);
    h.update(ml_kem_pk);
    h.finalize().into()
}

/// `welcome_binding` with the ML-KEM-768 ciphertext (fixed length) covered too.
pub fn hybrid_welcome_binding(nonce: &[u8; 32], eph_pk: &[u8; 33], ml_kem_ct: &[u8], wrapped: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(b"welcome-v2");
    h.update(nonce);
    h.update(eph_pk);
    h.update(ml_kem_ct);
    h.update(wrapped);
    h.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;

    // Other implementations compute the same digests: they must never change.
    #[test]
    fn bindings_are_stable() {
        assert_eq!(hex(&hello_binding(&[1; 32], &[2; 33])), "667b03900a50ff94bdfc45a9c1c553a4c416caab6f7e4392a1d8907de7087d7a");
        assert_eq!(hex(&welcome_binding(&[1; 32], &[2; 33], &[3; 64])), "6c0b4f5491bacd1992461417dbcbce34b12fece2d2806c3d9baaf1c07b8dcdba");
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
}
