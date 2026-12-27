//! Runs both ends of the root key handover.
use custody::{EphemeralKeys, Sealed};
use wire::{hybrid_hello_binding, hybrid_welcome_binding, Hello, Welcome};

pub fn start(nonce: [u8; 32]) -> (EphemeralKeys, Hello) {
    let keys = EphemeralKeys::generate();
    let evidence = hybrid_hello_binding(&nonce, &keys.pk.serialize(), &keys.ml_kem_pk);
    let hello = Hello { nonce, eph_pk: keys.pk, ml_kem_pk: keys.ml_kem_pk.clone(), evidence };
    (keys, hello)
}

pub fn answer(root: &[u8; 32], hello: &Hello) -> Option<Welcome> {
    let binding = hybrid_hello_binding(&hello.nonce, &hello.eph_pk.serialize(), &hello.ml_kem_pk);
    if hello.evidence != binding {
        return None;
    }
    let sealed = custody::seal(root, &hello.eph_pk, &hello.ml_kem_pk, &binding)?;
    let evidence = hybrid_welcome_binding(&hello.nonce, &sealed.eph_pk.serialize(), &sealed.ml_kem_ct, &sealed.wrapped);
    Some(Welcome { eph_pk: sealed.eph_pk, ml_kem_ct: sealed.ml_kem_ct, wrapped: sealed.wrapped, evidence })
}

pub fn finish(keys: &EphemeralKeys, hello: &Hello, welcome: &Welcome) -> Option<[u8; 32]> {
    let expected = hybrid_welcome_binding(&hello.nonce, &welcome.eph_pk.serialize(), &welcome.ml_kem_ct, &welcome.wrapped);
    if welcome.evidence != expected {
        return None;
    }
    let sealed =
        Sealed { eph_pk: welcome.eph_pk, ml_kem_ct: welcome.ml_kem_ct.clone(), wrapped: welcome.wrapped.clone() };
    custody::open(keys, &sealed, &hello.evidence)
}
