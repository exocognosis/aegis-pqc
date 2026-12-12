"""Sealed box: encrypts small secrets (API keys, session keys) to a recipient's RSA public key with RSA-OAEP
(MGF1-SHA-256, SHA-256). Encryption, not signing: out of the RSA signature policy."""
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def _oaep():
    return padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


class Recipient:
    def __init__(self):
        self._sk = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def public_key_bytes(self) -> bytes:
        return self._sk.public_key().public_bytes(serialization.Encoding.DER,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo)

    def open(self, sealed: bytes) -> bytes:
        return self._sk.decrypt(sealed, _oaep())


def seal(recipient_public_key: bytes, secret: bytes) -> bytes:
    pk = serialization.load_der_public_key(recipient_public_key)
    return pk.encrypt(secret, _oaep())
