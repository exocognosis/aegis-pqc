"""Key exchange service: classical X25519 only. The PY-X25519-001 refactor target.
This is the harvest-now-decrypt-later surface: anything encrypted under a
secret agreed this way is retro-decryptable by a quantum adversary."""
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives import serialization
class KeyExchange:
    def __init__(self, private_key=None):
        self._sk = private_key or X25519PrivateKey.generate()
        self._pk = self._sk.public_key()
    def public_key_bytes(self) -> bytes:
        return self._pk.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    def exchange(self, peer_public_bytes: bytes) -> bytes:
        return self._sk.exchange(X25519PublicKey.from_public_bytes(peer_public_bytes))
