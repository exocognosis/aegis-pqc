//! Runs both ends of the root key handover.
use custody::{EphemeralKeys, Sealed};
use wire::{hello_binding, welcome_binding, Hello, Welcome};

pub fn start(nonce: [u8; 32]) -> (EphemeralKeys, Hello) {
    let keys = EphemeralKeys::generate();
    let evidence = hello_binding(&nonce, &keys.pk.serialize());
    let hello = Hello { nonce, eph_pk: keys.pk, evidence };
    (keys, hello)
}

pub fn answer(root: &[u8; 32], hello: &Hello) -> Option<Welcome> {
    let binding = hello_binding(&hello.nonce, &hello.eph_pk.serialize());
    if hello.evidence != binding {
        return None;
    }
    let sealed = custody::seal(root, &hello.eph_pk, &binding);
    let evidence = welcome_binding(&hello.nonce, &sealed.eph_pk.serialize(), &sealed.wrapped);
    Some(Welcome { eph_pk: sealed.eph_pk, wrapped: sealed.wrapped, evidence })
}

pub fn finish(keys: &EphemeralKeys, hello: &Hello, welcome: &Welcome) -> Option<[u8; 32]> {
    let expected = welcome_binding(&hello.nonce, &welcome.eph_pk.serialize(), &welcome.wrapped);
    if welcome.evidence != expected {
        return None;
    }
    let sealed = Sealed { eph_pk: welcome.eph_pk, wrapped: welcome.wrapped.clone() };
    custody::open(keys, &sealed, &hello.evidence)
}
