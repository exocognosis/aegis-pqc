"""Build attestation: signs the SHA-256 digest of an artifact that a separate streaming step already computed, with
RSA-PSS over the prehashed digest (utils.Prehashed). The artifact itself never reaches this module."""
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils


class DigestSigner:
    def __init__(self):
        self._sk = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def public_key(self):
        return self._sk.public_key()

    def sign_digest(self, digest: bytes) -> bytes:
        return self._sk.sign(digest, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
                             utils.Prehashed(hashes.SHA256()))


def verify_digest(public_key, digest: bytes, signature: bytes) -> bool:
    try:
        public_key.verify(signature, digest, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32),
                          utils.Prehashed(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False
