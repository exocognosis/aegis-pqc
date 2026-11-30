"""Key exchange: MIGRATED by Aegis-PQC to hybrid X25519 + ML-KEM-768.
Classical exchange() is REMOVED: key agreement is the harvest-now-decrypt-later
surface, so there is no classical fallback path. Use initiate/respond."""
from hybrid_kex import HybridKeyExchange
class KeyExchange:
    def __init__(self, private_key=None):
        self._kex = HybridKeyExchange(x_key=private_key)
    def public_key_bytes(self) -> bytes: return self._kex.public_material()["x25519"]
    def public_material(self): return self._kex.public_material()
    def initiate(self, peer_material): return self._kex.initiate(peer_material)
    def respond(self, transcript: bytes) -> bytes: return self._kex.respond(transcript)
