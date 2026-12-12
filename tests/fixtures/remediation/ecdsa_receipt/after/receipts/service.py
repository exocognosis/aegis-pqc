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
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from pqcrypto.sign import ml_dsa_65

from . import aegis_pqc_rollout as rollout

# Unchanged from the original code: the classical signature algorithm and hash.
_ALGORITHM = ec.ECDSA(hashes.SHA256())
_ORPHAN_WAIT_S = 2.0  # how long a signer that lost the key-creation race waits for the winner's public key


def _spki(public_key) -> bytes:
    return public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _der_len(public_key):
    """Inclusive bounds of a DER ECDSA signature on this curve."""
    return (8, 2 * math.ceil(public_key.curve.key_size / 8) + 9)


def _replace(path, data):
    """Atomic write: a temporary file in the same directory, then rename over path."""
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def _load_ml_keypair(key_path):
    """The ML-DSA-65 (public, secret) pair stored beside the EC key; created on first need. The secret key is claimed
    with O_EXCL and the public key is written last (temporary file + rename), so a public key file means a complete
    pair. A secret key that never gets one (its writer died) is replaced by a new pair."""
    pk_path, sk_path = key_path + ".mldsa65.pub", key_path + ".mldsa65"
    if not os.path.exists(pk_path):
        pk, sk = ml_dsa_65.keygen()
        try:
            fd = os.open(sk_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            deadline = time.monotonic() + _ORPHAN_WAIT_S
            while not os.path.exists(pk_path) and time.monotonic() < deadline:
                time.sleep(0.01)
            if not os.path.exists(pk_path):
                _replace(sk_path, bytes(sk))   # orphaned secret key: a fresh pair replaces it
                _replace(pk_path, bytes(pk))
        else:
            with os.fdopen(fd, "wb") as f:
                f.write(bytes(sk))
            _replace(pk_path, bytes(pk))
    with open(pk_path, "rb") as f, open(sk_path, "rb") as g:
        return f.read(), g.read()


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
