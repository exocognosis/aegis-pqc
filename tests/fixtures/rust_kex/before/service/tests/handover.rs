#[test]
fn the_root_key_arrives() {
    let (keys, hello) = service::start([1; 32]);
    let welcome = service::answer(&[5; 32], &hello).unwrap();
    assert_eq!(service::finish(&keys, &hello, &welcome), Some([5; 32]));
}

#[test]
fn a_changed_message_is_refused() {
    let (keys, hello) = service::start([1; 32]);
    let mut welcome = service::answer(&[5; 32], &hello).unwrap();
    welcome.wrapped[0] ^= 1;
    assert_eq!(service::finish(&keys, &hello, &welcome), None);
    let mut other = hello.clone();
    other.nonce[0] ^= 1;
    assert!(service::answer(&[5; 32], &other).is_none());
}
