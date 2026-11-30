//! Token service: MIGRATED by Aegis-PQC to hybrid Ed25519 + ML-DSA-65.
//! Public API unchanged (from_seed / sign / verify / public_key_bytes).
mod hybrid;
use hybrid::HybridSigner;
pub struct TokenService { signer: HybridSigner }
impl TokenService {
    pub fn from_seed(seed: [u8; 32]) -> Self { Self { signer: HybridSigner::from_seeds(seed, seed) } }
    pub fn public_key_bytes(&self) -> [u8; 32] { self.signer.ed_public_key_bytes() }
    pub fn sign(&self, payload: &[u8]) -> Vec<u8> { self.signer.sign(payload) }
    pub fn verify(&self, payload: &[u8], signature: &[u8]) -> bool { self.signer.verify(payload, signature) }
}
