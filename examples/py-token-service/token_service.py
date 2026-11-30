"""Token service: classical Ed25519 only. The v0.2 refactor target."""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
class TokenService:
    def __init__(self, private_key=None):
        self._sk = private_key or Ed25519PrivateKey.generate()
        self._pk = self._sk.public_key()
    def public_key_bytes(self): return self._pk.public_bytes_raw()
    def sign(self, payload: bytes) -> bytes: return self._sk.sign(payload)
    def verify(self, payload: bytes, signature: bytes) -> bool:
        try: self._pk.verify(signature, payload); return True
        except Exception: return False
