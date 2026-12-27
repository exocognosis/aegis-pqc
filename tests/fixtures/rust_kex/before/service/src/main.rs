fn main() {
    let (keys, hello) = service::start([9; 32]);
    let welcome = service::answer(&[0x42; 32], &hello).expect("hello accepted");
    let root = service::finish(&keys, &hello, &welcome).expect("welcome accepted");
    println!("handover complete: {}", root == [0x42; 32]);
}
