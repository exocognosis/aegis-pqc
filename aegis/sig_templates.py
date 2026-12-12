"""Reference examples for the staged RSA and ECDSA policies (design 2026-12-11, section 1).

Each is written in the staged shape: the module passes its classical and ML-DSA-65 sign/verify callables to the
rollout helper (aegis_pqc_rollout.py, installed beside it by Aegis), which owns the mode and the hybrid wire format.
The examples are hashed into their policy definitions, so editing one changes that policy's signed hash."""

HYBRID_RSA = '''"""Reference example (Aegis-PQC): staged RSA -> hybrid RSA + ML-DSA-65 (FIPS 204) signing.

The rollout helper owns the mode (AEGIS_PQC_SIGNATURE_MODE) and the hybrid wire format; this module
only passes it sign/verify callables. The RSA padding and hash are exactly the ones used before.
The ML-DSA-65 key pair is created lazily and persisted beside the RSA key."""
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from pqcrypto.sign import ml_dsa_65

import aegis_pqc_rollout as rollout

# Unchanged from the original code: the classical padding and hash objects.
_PADDING = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)
_HASH = hashes.SHA256()


def _spki(public_key):
    """DER SubjectPublicKeyInfo: AEGIS_PQC_PEER_KEYS is keyed by its SHA-256 hex."""
    return public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _rsa_verify(public_key):
    def check(signature, payload):
        try:
            public_key.verify(signature, payload, _PADDING, _HASH)
        except InvalidSignature:
            return False
        return True
    return check


def _ml_verify(ml_public_key):
    if ml_public_key is None:
        return None  # no ML-DSA-65 key: rollout.verify decides
    def check(signature, payload):
        ml_dsa_65.verify(ml_public_key, payload, signature)  # raises on a bad signature
        return True
    return check


class RSASigner:
    """Signs with the RSA private key stored at key_path (PEM)."""

    def __init__(self, key_path):
        self._key_path = key_path
        with open(key_path, "rb") as f:
            self._key = serialization.load_pem_private_key(f.read(), password=None)
        self._ml = None

    def public_key_bytes(self):
        """Unchanged: the RSA public key (DER SubjectPublicKeyInfo)."""
        return _spki(self._key.public_key())

    def _ml_keypair(self, create):
        """The ML-DSA-65 (public, secret) pair stored beside the RSA key; created and persisted once, on first need."""
        if self._ml is None:
            pk_path, sk_path = self._key_path + ".mldsa65.pub", self._key_path + ".mldsa65"
            if os.path.exists(sk_path):
                with open(pk_path, "rb") as f, open(sk_path, "rb") as g:
                    self._ml = (f.read(), g.read())
            elif create:
                pk, sk = ml_dsa_65.keygen()
                with open(pk_path, "wb") as f:
                    f.write(bytes(pk))
                with os.fdopen(os.open(sk_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
                    f.write(bytes(sk))
                self._ml = (bytes(pk), bytes(sk))
        return self._ml

    def pqc_public_key_bytes(self):
        """For operators: the ML-DSA-65 public key to give every verifier. Creates the key pair if absent."""
        return self._ml_keypair(create=True)[0]

    def sign(self, payload):
        return rollout.sign(rollout.mode(), payload,
                            lambda p: self._key.sign(p, _PADDING, _HASH),
                            lambda p: bytes(ml_dsa_65.sign(self._ml_keypair(create=True)[1], p)))

    def verify(self, payload, signature):
        mode = rollout.mode()
        pair = None if mode == "classical" else self._ml_keypair(create=False)
        public_key = self._key.public_key()
        return rollout.verify(mode, payload, signature, _rsa_verify(public_key), _ml_verify(pair and pair[0]),
                              classical_len=public_key.key_size // 8)


class RSAVerifier:
    """Verifies a peer's signatures with its RSA public key. The peer's ML-DSA-65 public key comes from
    pqc_public_key, else from AEGIS_PQC_PEER_KEYS (keyed by SHA-256 of the DER SubjectPublicKeyInfo)."""

    def __init__(self, public_key, pqc_public_key=None):
        self._public_key = public_key
        self._pqc_public_key = pqc_public_key

    def verify(self, payload, signature):
        ml_public_key = self._pqc_public_key
        if ml_public_key is None:
            ml_public_key = rollout.peer_pqc_key(_spki(self._public_key))
        return rollout.verify(rollout.mode(), payload, signature, _rsa_verify(self._public_key),
                              _ml_verify(ml_public_key), classical_len=self._public_key.key_size // 8)
'''

HYBRID_ECDSA = '''"""Reference example (Aegis-PQC): staged ECDSA -> hybrid ECDSA + ML-DSA-65 (FIPS 204) signing.

The rollout helper owns the mode (AEGIS_PQC_SIGNATURE_MODE) and the hybrid wire format; this module
only passes it sign/verify callables. The curve and hash are exactly the ones used before.
ECDSA signatures are randomised: compare verification results, never signature bytes.
The ML-DSA-65 key pair is created lazily and persisted beside the EC key."""
import math
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from pqcrypto.sign import ml_dsa_65

import aegis_pqc_rollout as rollout

# Unchanged from the original code: the classical signature algorithm and hash.
_ALGORITHM = ec.ECDSA(hashes.SHA256())


def _spki(public_key):
    """DER SubjectPublicKeyInfo: AEGIS_PQC_PEER_KEYS is keyed by its SHA-256 hex."""
    return public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _der_len(public_key):
    """Inclusive bounds of a DER ECDSA signature on this curve."""
    return (8, 2 * math.ceil(public_key.curve.key_size / 8) + 9)


def _ecdsa_verify(public_key):
    def check(signature, payload):
        try:
            public_key.verify(signature, payload, _ALGORITHM)
        except InvalidSignature:
            return False
        return True
    return check


def _ml_verify(ml_public_key):
    if ml_public_key is None:
        return None  # no ML-DSA-65 key: rollout.verify decides
    def check(signature, payload):
        ml_dsa_65.verify(ml_public_key, payload, signature)  # raises on a bad signature
        return True
    return check


class ECDSASigner:
    """Signs with the EC private key stored at key_path (PEM)."""

    def __init__(self, key_path):
        self._key_path = key_path
        with open(key_path, "rb") as f:
            self._key = serialization.load_pem_private_key(f.read(), password=None)
        self._ml = None

    def public_key_bytes(self):
        """Unchanged: the EC public key (DER SubjectPublicKeyInfo)."""
        return _spki(self._key.public_key())

    def _ml_keypair(self, create):
        """The ML-DSA-65 (public, secret) pair stored beside the EC key; created and persisted once, on first need."""
        if self._ml is None:
            pk_path, sk_path = self._key_path + ".mldsa65.pub", self._key_path + ".mldsa65"
            if os.path.exists(sk_path):
                with open(pk_path, "rb") as f, open(sk_path, "rb") as g:
                    self._ml = (f.read(), g.read())
            elif create:
                pk, sk = ml_dsa_65.keygen()
                with open(pk_path, "wb") as f:
                    f.write(bytes(pk))
                with os.fdopen(os.open(sk_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
                    f.write(bytes(sk))
                self._ml = (bytes(pk), bytes(sk))
        return self._ml

    def pqc_public_key_bytes(self):
        """For operators: the ML-DSA-65 public key to give every verifier. Creates the key pair if absent."""
        return self._ml_keypair(create=True)[0]

    def sign(self, payload):
        return rollout.sign(rollout.mode(), payload,
                            lambda p: self._key.sign(p, _ALGORITHM),
                            lambda p: bytes(ml_dsa_65.sign(self._ml_keypair(create=True)[1], p)))

    def verify(self, payload, signature):
        mode = rollout.mode()
        pair = None if mode == "classical" else self._ml_keypair(create=False)
        public_key = self._key.public_key()
        return rollout.verify(mode, payload, signature, _ecdsa_verify(public_key), _ml_verify(pair and pair[0]),
                              classical_len=_der_len(public_key))


class ECDSAVerifier:
    """Verifies a peer's signatures with its EC public key. The peer's ML-DSA-65 public key comes from
    pqc_public_key, else from AEGIS_PQC_PEER_KEYS (keyed by SHA-256 of the DER SubjectPublicKeyInfo)."""

    def __init__(self, public_key, pqc_public_key=None):
        self._public_key = public_key
        self._pqc_public_key = pqc_public_key

    def verify(self, payload, signature):
        ml_public_key = self._pqc_public_key
        if ml_public_key is None:
            ml_public_key = rollout.peer_pqc_key(_spki(self._public_key))
        return rollout.verify(rollout.mode(), payload, signature, _ecdsa_verify(self._public_key),
                              _ml_verify(ml_public_key), classical_len=_der_len(self._public_key))
'''
