// Demo vulnerable service - classical crypto everywhere
use rsa::RsaPrivateKey;
use p256::ecdsa::{SigningKey, VerifyingKey};
use ed25519_dalek::Keypair;
use x25519_dalek::StaticSecret;
use jsonwebtoken::{encode, Header, Algorithm};
pub fn setup() {
    let rsa_key = RsaPrivateKey::new(&mut rng, 2048).unwrap(); // RSA-2048 signing
    let ec = SigningKey::random(&mut rng); // ECDSA P-256
    let ed = Keypair::generate(&mut rng); // Ed25519 identity
    let dh = StaticSecret::random_from_rng(rng); // X25519 key agreement - HNDL risk
    let tok = encode(&Header::new(Algorithm::RS256), &claims, &key); // JWT RS256
    let cert = x509::load_pem(cert_pem); // X.509 classical cert
    let digest = sha1::digest(data); // SHA-1 legacy
}
