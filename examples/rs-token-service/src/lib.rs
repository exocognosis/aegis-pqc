//! Token service: classical Ed25519 only. The RS-ED25519-001 refactor target.
use ed25519_dalek::{Signature, SigningKey, VerifyingKey, Signer, Verifier};
pub struct TokenService { sk: SigningKey, pk: VerifyingKey }
impl TokenService {
    pub fn from_seed(seed: [u8; 32]) -> Self { let sk = SigningKey::from_bytes(&seed); let pk = sk.verifying_key(); Self { sk, pk } }
    pub fn public_key_bytes(&self) -> [u8; 32] { self.pk.to_bytes() }
    pub fn sign(&self, payload: &[u8]) -> Vec<u8> { self.sk.sign(payload).to_bytes().to_vec() }
    pub fn verify(&self, payload: &[u8], signature: &[u8]) -> bool {
        let Ok(sig) = Signature::from_slice(signature) else { return false };
        self.pk.verify(payload, &sig).is_ok()
    }
}
