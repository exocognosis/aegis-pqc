"""Reference examples for the staged RSA and ECDSA policies (design 2026-12-11, section 1).

Each is written in the staged shape: the module passes its classical and ML-DSA-65 sign/verify callables to the
rollout helper (aegis_pqc_rollout.py, installed beside it by Aegis), which owns the mode and the hybrid wire format.
The verify callables are defs nested in the verifying method and passed by name, the shape the rollout shape check
(aegis/remediate/rollout_shape.py) accepts. The examples are hashed into their policy definitions, so editing one
changes that policy's signed hash."""

HYBRID_RSA = '''"""Reference example (Aegis-PQC): staged RSA -> hybrid RSA + ML-DSA-65 (FIPS 204) signing.

The rollout helper owns the mode (AEGIS_PQC_SIGNATURE_MODE) and the hybrid wire format; this module
only passes it sign/verify callables. The RSA padding and hash are exactly the ones used before.
The ML-DSA-65 key pair is created lazily and persisted beside the RSA key."""
import os
import tempfile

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


def _load_ml_keypair(key_path, create):
    """The ML-DSA-65 (public, secret) pair stored beside the classical key, or None (absent and create is False).

    One file holds the pair (public key, then secret key; fixed sizes). It is created complete or not at all: the
    pair is written to a temporary file in the same directory and hard-linked into place, which fails if the file
    exists. A signer that loses that race discards its own pair and loads the winner's. A file of the wrong length
    is an error, never replaced."""
    # Raw key files are illustrative: persist the ML-DSA-65 key the same way this repository persists its RSA key.
    path = key_path + ".mldsa65"
    if create and not os.path.exists(path):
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
    if not os.path.exists(path):
        return None
    with open(path, "rb") as f:
        raw = f.read()
    if len(raw) != ml_dsa_65.PUBLIC_KEY_SIZE + ml_dsa_65.SECRET_KEY_SIZE:
        raise ValueError("malformed ML-DSA-65 key file %s: %d bytes" % (path, len(raw)))
    return raw[:ml_dsa_65.PUBLIC_KEY_SIZE], raw[ml_dsa_65.PUBLIC_KEY_SIZE:]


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
        if self._ml is None:
            self._ml = _load_ml_keypair(self._key_path, create)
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

        def verify_classical(sig, p):
            try:
                public_key.verify(sig, p, _PADDING, _HASH)
            except InvalidSignature:
                return False
            return True

        def verify_pqc(sig, p):
            ml_dsa_65.verify(pair[0], p, sig)  # raises on a bad signature
            return True

        # No ML-DSA-65 key: pass None and rollout.verify decides.
        return rollout.verify(mode, payload, signature, verify_classical, verify_pqc if pair else None,
                              classical_len=(public_key.key_size + 7) // 8)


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

        def verify_classical(sig, p):
            try:
                self._public_key.verify(sig, p, _PADDING, _HASH)
            except InvalidSignature:
                return False
            return True

        def verify_pqc(sig, p):
            ml_dsa_65.verify(ml_public_key, p, sig)  # raises on a bad signature
            return True

        # No ML-DSA-65 key: pass None and rollout.verify decides.
        return rollout.verify(rollout.mode(), payload, signature, verify_classical,
                              verify_pqc if ml_public_key else None, classical_len=(self._public_key.key_size + 7) // 8)
'''

HYBRID_ECDSA = '''"""Reference example (Aegis-PQC): staged ECDSA -> hybrid ECDSA + ML-DSA-65 (FIPS 204) signing.

The rollout helper owns the mode (AEGIS_PQC_SIGNATURE_MODE) and the hybrid wire format; this module
only passes it sign/verify callables. The curve and hash are exactly the ones used before.
ECDSA signatures are randomised: compare verification results, never signature bytes.
The ML-DSA-65 key pair is created lazily and persisted beside the EC key."""
import math
import os
import tempfile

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


def _load_ml_keypair(key_path, create):
    """The ML-DSA-65 (public, secret) pair stored beside the classical key, or None (absent and create is False).

    One file holds the pair (public key, then secret key; fixed sizes). It is created complete or not at all: the
    pair is written to a temporary file in the same directory and hard-linked into place, which fails if the file
    exists. A signer that loses that race discards its own pair and loads the winner's. A file of the wrong length
    is an error, never replaced."""
    # Raw key files are illustrative: persist the ML-DSA-65 key the same way this repository persists its EC key.
    path = key_path + ".mldsa65"
    if create and not os.path.exists(path):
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
    if not os.path.exists(path):
        return None
    with open(path, "rb") as f:
        raw = f.read()
    if len(raw) != ml_dsa_65.PUBLIC_KEY_SIZE + ml_dsa_65.SECRET_KEY_SIZE:
        raise ValueError("malformed ML-DSA-65 key file %s: %d bytes" % (path, len(raw)))
    return raw[:ml_dsa_65.PUBLIC_KEY_SIZE], raw[ml_dsa_65.PUBLIC_KEY_SIZE:]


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
        if self._ml is None:
            self._ml = _load_ml_keypair(self._key_path, create)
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

        def verify_classical(sig, p):
            try:
                public_key.verify(sig, p, _ALGORITHM)
            except InvalidSignature:
                return False
            return True

        def verify_pqc(sig, p):
            ml_dsa_65.verify(pair[0], p, sig)  # raises on a bad signature
            return True

        # No ML-DSA-65 key: pass None and rollout.verify decides.
        return rollout.verify(mode, payload, signature, verify_classical, verify_pqc if pair else None,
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

        def verify_classical(sig, p):
            try:
                self._public_key.verify(sig, p, _ALGORITHM)
            except InvalidSignature:
                return False
            return True

        def verify_pqc(sig, p):
            ml_dsa_65.verify(ml_public_key, p, sig)  # raises on a bad signature
            return True

        # No ML-DSA-65 key: pass None and rollout.verify decides.
        return rollout.verify(rollout.mode(), payload, signature, verify_classical,
                              verify_pqc if ml_public_key else None, classical_len=_der_len(self._public_key))
'''
