//! Hands the root key to a peer over an ephemeral ECDH exchange.
use ml_kem::{
    kem::{Decapsulate, Encapsulate, Kem, KeyExport, TryKeyInit},
    DecapsulationKey, EncapsulationKey, MlKem768,
};
use secp256k1::{ecdh::SharedSecret, rand::rngs::OsRng, PublicKey, Secp256k1, SecretKey};
use sha3::{Digest, Sha3_256};

pub struct EphemeralKeys {
    sk: SecretKey,
    pub pk: PublicKey,
    ml_kem_sk: DecapsulationKey<MlKem768>,
    pub ml_kem_pk: Vec<u8>,
}

impl EphemeralKeys {
    pub fn generate() -> Self {
        let (sk, pk) = Secp256k1::new().generate_keypair(&mut OsRng);
        let (ml_kem_sk, ml_kem_pk) = MlKem768::generate_keypair();
        Self { sk, pk, ml_kem_sk, ml_kem_pk: ml_kem_pk.to_bytes().to_vec() }
    }
}

pub struct Sealed {
    pub eph_pk: PublicKey,
    pub ml_kem_ct: Vec<u8>,
    pub wrapped: Vec<u8>,
}

/// Seals `root` for the holder of `peer_pk` and `ml_kem_pk`; `binding` is authenticated with it. None when `ml_kem_pk`
/// is not an ML-KEM-768 key.
pub fn seal(root: &[u8; 32], peer_pk: &PublicKey, ml_kem_pk: &[u8], binding: &[u8; 32]) -> Option<Sealed> {
    let recipient = EncapsulationKey::<MlKem768>::new_from_slice(ml_kem_pk).ok()?;
    let (ml_kem_ct, ml_kem_ss) = recipient.encapsulate();
    let (sk, eph_pk) = Secp256k1::new().generate_keypair(&mut OsRng);
    let key = handshake_key(ml_kem_ss.as_slice(), peer_pk, &sk, &eph_pk, peer_pk);
    Some(Sealed { eph_pk, ml_kem_ct: ml_kem_ct.to_vec(), wrapped: wrap(&key, root, binding) })
}

pub fn open(keys: &EphemeralKeys, sealed: &Sealed, binding: &[u8; 32]) -> Option<[u8; 32]> {
    let ml_kem_ss = keys.ml_kem_sk.decapsulate_slice(&sealed.ml_kem_ct).ok()?;
    let key = handshake_key(ml_kem_ss.as_slice(), &sealed.eph_pk, &keys.sk, &sealed.eph_pk, &keys.pk);
    unwrap(&key, &sealed.wrapped, binding)
}

fn handshake_key(ml_kem_ss: &[u8], peer: &PublicKey, sk: &SecretKey, sender: &PublicKey, recipient: &PublicKey) -> [u8; 32] {
    let ec_ss = SharedSecret::new(peer, sk);
    let mut h = Sha3_256::new();
    h.update(ml_kem_ss);
    h.update(ec_ss.as_ref());
    h.update(sender.serialize());
    h.update(recipient.serialize());
    h.update(b"custody-root-v2/secp256k1+ML-KEM-768");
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
        let sealed = seal(&[0x42; 32], &keys.pk, &keys.ml_kem_pk, &[7; 32]).unwrap();
        let opened = open(&keys, &sealed, &[7; 32]);
        assert_eq!(opened, Some([0x42; 32]));
    }

    #[test]
    fn another_binding_is_refused() {
        let keys = EphemeralKeys::generate();
        let sealed = seal(&[0x42; 32], &keys.pk, &keys.ml_kem_pk, &[7; 32]).unwrap();
        let opened = open(&keys, &sealed, &[8; 32]);
        assert_eq!(opened, None);
    }
}
