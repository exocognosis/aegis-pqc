use wire::{hybrid_hello_binding, hybrid_welcome_binding};

#[test]
fn bindings_cover_the_ml_kem_values() {
    let (nonce, pk) = ([1; 32], [2; 33]);
    assert_ne!(hybrid_hello_binding(&nonce, &pk, &[3; 1184]), hybrid_hello_binding(&nonce, &pk, &[4; 1184]));
    assert_ne!(
        hybrid_welcome_binding(&nonce, &pk, &[3; 1088], &[5; 64]),
        hybrid_welcome_binding(&nonce, &pk, &[4; 1088], &[5; 64])
    );
}
