"""Receipt service: issues and checks ECDSA P-256 (SHA-256) signed purchase receipts. The signer's EC private key is
a PEM file; verifiers are given the signer's public key as DER SubjectPublicKeyInfo (public_key_bytes())."""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


def _spki(public_key) -> bytes:
    return public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


class ReceiptSigner:
    """Signs receipts with the EC private key stored at key_path (PEM)."""

    def __init__(self, key_path: str):
        with open(key_path, "rb") as f:
            self._key = serialization.load_pem_private_key(f.read(), password=None)

    def public_key_bytes(self) -> bytes:
        return _spki(self._key.public_key())

    def sign(self, receipt: bytes) -> bytes:
        return self._key.sign(receipt, ec.ECDSA(hashes.SHA256()))


class ReceiptVerifier:
    """Checks receipts against the signer's EC public key (DER SubjectPublicKeyInfo)."""

    def __init__(self, public_key: bytes):
        self._pk = serialization.load_der_public_key(public_key)

    def verify(self, receipt: bytes, signature: bytes) -> bool:
        try:
            self._pk.verify(signature, receipt, ec.ECDSA(hashes.SHA256()))
            return True
        except InvalidSignature:
            return False
