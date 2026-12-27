//! Hands the root key to a peer over an ephemeral ECDH exchange.
use secp256k1::{ecdh::SharedSecret, rand::rngs::OsRng, PublicKey, Secp256k1, SecretKey};
use sha3::{Digest, Sha3_256};

pub struct EphemeralKeys {
    sk: SecretKey,
    pub pk: PublicKey,
}

impl EphemeralKeys {
    pub fn generate() -> Self {
        let (sk, pk) = Secp256k1::new().generate_keypair(&mut OsRng);
        Self { sk, pk }
    }
}

pub struct Sealed {
    pub eph_pk: PublicKey,
    pub wrapped: Vec<u8>,
}

/// Seals `root` for the holder of `peer_pk`; `binding` is authenticated with it.
pub fn seal(root: &[u8; 32], peer_pk: &PublicKey, binding: &[u8; 32]) -> Sealed {
    let own = EphemeralKeys::generate();
    let key = handshake_key(peer_pk, &own.sk);
    Sealed { eph_pk: own.pk, wrapped: wrap(&key, root, binding) }
}

pub fn open(keys: &EphemeralKeys, sealed: &Sealed, binding: &[u8; 32]) -> Option<[u8; 32]> {
    let key = handshake_key(&sealed.eph_pk, &keys.sk);
    unwrap(&key, &sealed.wrapped, binding)
}

fn handshake_key(peer: &PublicKey, sk: &SecretKey) -> [u8; 32] {
    let ec_ss = SharedSecret::new(peer, sk);
    let mut h = Sha3_256::new();
    h.update(b"custody-root-v1");
    h.update(ec_ss.as_ref());
    h.finalize().into()
}

fn block(label: &[u8], key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    let mut h = Sha3_256::new();
    h.update(label);
    h.update(key);
    h.update(data);
    h.finalize().into()
}

fn wrap(key: &[u8; 32], root: &[u8; 32], binding: &[u8; 32]) -> Vec<u8> {
    let pad = block(b"pad", key, b"");
    let body: Vec<u8> = root.iter().zip(pad).map(|(a, b)| a ^ b).collect();
    let tag = block(b"tag", key, &[&body[..], &binding[..]].concat());
    [&body[..], &tag[..]].concat()
}

fn unwrap(key: &[u8; 32], wrapped: &[u8], binding: &[u8; 32]) -> Option<[u8; 32]> {
    if wrapped.len() != 64 {
        return None;
    }
    let (body, tag) = wrapped.split_at(32);
    if block(b"tag", key, &[body, &binding[..]].concat()) != tag {
        return None;
    }
    let pad = block(b"pad", key, b"");
    let root: Vec<u8> = body.iter().zip(pad).map(|(a, b)| a ^ b).collect();
    root.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_then_open() {
        let keys = EphemeralKeys::generate();
        let sealed = seal(&[0x42; 32], &keys.pk, &[7; 32]);
        let opened = open(&keys, &sealed, &[7; 32]);
        assert_eq!(opened, Some([0x42; 32]));
    }

    #[test]
    fn another_binding_is_refused() {
        let keys = EphemeralKeys::generate();
        let sealed = seal(&[0x42; 32], &keys.pk, &[7; 32]);
        let opened = open(&keys, &sealed, &[8; 32]);
        assert_eq!(opened, None);
    }
}
