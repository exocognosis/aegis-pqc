"""Receipt service: issues and checks ECDSA P-256 (SHA-256) signed purchase receipts. The signer's EC private key is
a PEM file; verifiers are given the signer's public key as DER SubjectPublicKeyInfo (public_key_bytes()).

Migrated by Aegis-PQC to a staged hybrid ECDSA + ML-DSA-65 (FIPS 204) rollout: AEGIS_PQC_SIGNATURE_MODE (read at
every call) decides whether sign() returns ECDSA or the hybrid encoding, and which kinds verify() accepts. The curve
and hash are unchanged; ECDSA signatures stay randomised. The ML-DSA-65 key pair is persisted beside the PEM key;
operators give pqc_public_key_bytes() to every verifier (AEGIS_PQC_PEER_KEYS, keyed by SHA-256 of the DER
SubjectPublicKeyInfo) before sign-hybrid."""
import math
import os
import tempfile

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from pqcrypto.sign import ml_dsa_65

from . import aegis_pqc_rollout as rollout

# Unchanged from the original code: the classical signature algorithm and hash.
_ALGORITHM = ec.ECDSA(hashes.SHA256())


def _spki(public_key) -> bytes:
    return public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _der_len(public_key):
    """Inclusive bounds of a DER ECDSA signature on this curve."""
    return (8, 2 * math.ceil(public_key.curve.key_size / 8) + 9)


def _load_ml_keypair(key_path):
    """The ML-DSA-65 (public, secret) pair stored beside the EC key; created on first need. One file holds the pair
    (public key, then secret key). It is created complete or not at all: written to a temporary file in the same
    directory and hard-linked into place, which fails if the file exists, and a signer that loses that race loads
    the winner's pair. A file of the wrong length is an error, never replaced."""
    path = key_path + ".mldsa65"
    if not os.path.exists(path):
        pk, sk = ml_dsa_65.keygen()
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".")  # mode 0600
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(bytes(pk) + bytes(sk))
            try:
                os.link(tmp, path)
            except FileExistsError:
                pass  # another signer created the pair first: load theirs
        finally:
            os.unlink(tmp)
    with open(path, "rb") as f:
        raw = f.read()
    if len(raw) != ml_dsa_65.PUBLIC_KEY_SIZE + ml_dsa_65.SECRET_KEY_SIZE:
        raise ValueError("malformed ML-DSA-65 key file %s: %d bytes" % (path, len(raw)))
    return raw[:ml_dsa_65.PUBLIC_KEY_SIZE], raw[ml_dsa_65.PUBLIC_KEY_SIZE:]


class ReceiptSigner:
    """Signs receipts with the EC private key stored at key_path (PEM)."""

    def __init__(self, key_path: str):
        self._key_path = key_path
        with open(key_path, "rb") as f:
            self._key = serialization.load_pem_private_key(f.read(), password=None)
        self._ml = None

    def public_key_bytes(self) -> bytes:
        return _spki(self._key.public_key())

    def _ml_keypair(self):
        if self._ml is None:
            self._ml = _load_ml_keypair(self._key_path)
        return self._ml

    def pqc_public_key_bytes(self) -> bytes:
        """For operators: the ML-DSA-65 public key to give every verifier. Creates the key pair if absent."""
        return self._ml_keypair()[0]

    def sign(self, receipt: bytes) -> bytes:
        return rollout.sign(rollout.mode(), receipt,
                            lambda p: self._key.sign(p, _ALGORITHM),
                            lambda p: bytes(ml_dsa_65.sign(self._ml_keypair()[1], p)))


class ReceiptVerifier:
    """Checks receipts against the signer's EC public key (DER SubjectPublicKeyInfo). The signer's ML-DSA-65 public
    key comes from pqc_public_key, else from AEGIS_PQC_PEER_KEYS (keyed by SHA-256 of that DER)."""

    def __init__(self, public_key: bytes, pqc_public_key: bytes | None = None):
        self._raw = bytes(public_key)
        self._pk = serialization.load_der_public_key(public_key)
        self._pqc_pk = bytes(pqc_public_key) if pqc_public_key is not None else None

    def verify(self, receipt: bytes, signature: bytes) -> bool:
        ml_public_key = self._pqc_pk
        if ml_public_key is None:
            ml_public_key = rollout.peer_pqc_key(self._raw)

        def verify_classical(sig, p):
            try:
                self._pk.verify(sig, p, _ALGORITHM)
            except InvalidSignature:
                return False
            return True

        def verify_pqc(sig, p):
            ml_dsa_65.verify(ml_public_key, p, sig)  # raises on a bad signature
            return True

        # No ML-DSA-65 key: pass None and rollout.verify decides.
        return rollout.verify(rollout.mode(), receipt, signature, verify_classical,
                              verify_pqc if ml_public_key else None, classical_len=_der_len(self._pk))
