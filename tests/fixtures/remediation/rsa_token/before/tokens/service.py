"""Token service: issues and checks RSA-PSS (SHA-256) signed tokens. The signer's RSA private key is a PEM file;
verifiers are given the signer's public key as DER SubjectPublicKeyInfo (public_key_bytes())."""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding


def _spki(public_key) -> bytes:
    return public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


class TokenSigner:
    """Signs tokens with the RSA private key stored at key_path (PEM)."""

    def __init__(self, key_path: str):
        with open(key_path, "rb") as f:
            self._key = serialization.load_pem_private_key(f.read(), password=None)

    def public_key_bytes(self) -> bytes:
        return _spki(self._key.public_key())

    def sign(self, token: bytes) -> bytes:
        return self._key.sign(token, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                              hashes.SHA256())


class TokenVerifier:
    """Checks tokens against the signer's RSA public key (DER SubjectPublicKeyInfo)."""

    def __init__(self, public_key: bytes):
        self._pk = serialization.load_der_public_key(public_key)

    def verify(self, token: bytes, signature: bytes) -> bool:
        try:
            self._pk.verify(signature, token,
                            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                            hashes.SHA256())
            return True
        except InvalidSignature:
            return False
