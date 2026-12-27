use custody::{open, seal, EphemeralKeys};
const ROOT: [u8; 32] = [0x42; 32];
const BINDING: [u8; 32] = [7; 32];

#[test]
fn both_sides_derive_the_same_key() {
    let keys = EphemeralKeys::generate();
    let sealed = seal(&ROOT, &keys.pk, &keys.ml_kem_pk, &BINDING).unwrap();
    assert_eq!(open(&keys, &sealed, &BINDING), Some(ROOT));
}

#[test]
fn a_changed_ciphertext_is_refused() {
    let keys = EphemeralKeys::generate();
    let mut sealed = seal(&ROOT, &keys.pk, &keys.ml_kem_pk, &BINDING).unwrap();
    sealed.ml_kem_ct[9] ^= 1;
    assert_eq!(open(&keys, &sealed, &BINDING), None);
}

#[test]
fn classical_only_is_refused() {
    let keys = EphemeralKeys::generate();
    assert!(seal(&ROOT, &keys.pk, &[], &BINDING).is_none());
    let mut sealed = seal(&ROOT, &keys.pk, &keys.ml_kem_pk, &BINDING).unwrap();
    sealed.ml_kem_ct.clear();
    assert_eq!(open(&keys, &sealed, &BINDING), None);
}
