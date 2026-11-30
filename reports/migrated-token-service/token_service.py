"""Token service: MIGRATED by Aegis-PQC to hybrid Ed25519 + ML-DSA-65.
Public API unchanged (sign / verify / public_key_bytes)."""
from hybrid_signer import HybridSigner
class TokenService:
    def __init__(self, private_key=None):
        self._signer = HybridSigner(ed_key=private_key)
    def public_key_bytes(self): return self._signer.public_material()["ed25519"]
    def public_material(self): return self._signer.public_material()
    def sign(self, payload: bytes) -> bytes: return self._signer.sign(payload)
    def verify(self, payload: bytes, signature: bytes) -> bool: return self._signer.verify(payload, signature)
