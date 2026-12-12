"""Request signer backed by persisted Ed25519 + ML-DSA-65 keys (hybrid, migrated by Aegis-PQC)."""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pqcrypto.sign import ml_dsa_65

from . import hybrid


class Signer:
    def __init__(self, store, key_id="request-signing"):
        raw = store.get(key_id)
        if raw is None:
            raw = Ed25519PrivateKey.generate().private_bytes_raw()
            store.put(key_id, raw)
        self._sk = Ed25519PrivateKey.from_private_bytes(raw)
        self._pk = self._sk.public_key()
        self._ml_pk, self._ml_sk = hybrid.ml_keypair(store, key_id)

    def public_key(self) -> bytes:
        return self._pk.public_bytes_raw()

    def sign(self, payload: bytes) -> bytes:
        return hybrid.encode(self._sk.sign(hybrid.DOM + payload), bytes(ml_dsa_65.sign(self._ml_sk, hybrid.DOM + payload)))

    def verify(self, payload: bytes, signature: bytes) -> bool:
        parts = hybrid.decode(signature)
        if parts is None:
            return False
        ed_sig, ml_sig = parts
        try:
            self._pk.verify(ed_sig, hybrid.DOM + payload)
            ml_dsa_65.verify(self._ml_pk, hybrid.DOM + payload, ml_sig)
            return True
        except Exception:
            return False
