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
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding
from pqcrypto.sign import ml_dsa_65

import aegis_pqc_rollout as rollout

# Unchanged from the original code: the classical padding and hash objects.
_PADDING = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)
_HASH = hashes.SHA256()
_ORPHAN_WAIT_S = 2.0  # how long a signer that lost the key-creation race waits for the winner's public key


def _spki(public_key):
    """DER SubjectPublicKeyInfo: AEGIS_PQC_PEER_KEYS is keyed by its SHA-256 hex."""
    return public_key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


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


def _load_ml_keypair(key_path, create):
    """The ML-DSA-65 (public, secret) pair stored beside the classical key, or None (absent and create is False).

    The secret key is claimed with O_EXCL and the public key is written last (temporary file + rename), so a public
    key file means a complete pair. A signer that loses the race waits for the winner's public key. A secret key that
    never gets one (its writer died) is replaced by a new pair: ML-DSA public keys are not derived from the secret
    key here, so the pair is regenerated, never half-reused."""
    # Raw key files are illustrative: persist the ML-DSA-65 key the same way this repository persists its RSA key.
    pk_path, sk_path = key_path + ".mldsa65.pub", key_path + ".mldsa65"
    if not os.path.exists(pk_path) and create:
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
    if not os.path.exists(pk_path):
        return None
    with open(pk_path, "rb") as f, open(sk_path, "rb") as g:
        return f.read(), g.read()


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
                              verify_pqc if ml_public_key else None, classical_len=self._public_key.key_size // 8)
'''

HYBRID_ECDSA = '''"""Reference example (Aegis-PQC): staged ECDSA -> hybrid ECDSA + ML-DSA-65 (FIPS 204) signing.

The rollout helper owns the mode (AEGIS_PQC_SIGNATURE_MODE) and the hybrid wire format; this module
only passes it sign/verify callables. The curve and hash are exactly the ones used before.
ECDSA signatures are randomised: compare verification results, never signature bytes.
The ML-DSA-65 key pair is created lazily and persisted beside the EC key."""
import math
import os
import tempfile
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from pqcrypto.sign import ml_dsa_65

import aegis_pqc_rollout as rollout

# Unchanged from the original code: the classical signature algorithm and hash.
_ALGORITHM = ec.ECDSA(hashes.SHA256())
_ORPHAN_WAIT_S = 2.0  # how long a signer that lost the key-creation race waits for the winner's public key


def _spki(public_key):
    """DER SubjectPublicKeyInfo: AEGIS_PQC_PEER_KEYS is keyed by its SHA-256 hex."""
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


def _load_ml_keypair(key_path, create):
    """The ML-DSA-65 (public, secret) pair stored beside the classical key, or None (absent and create is False).

    The secret key is claimed with O_EXCL and the public key is written last (temporary file + rename), so a public
    key file means a complete pair. A signer that loses the race waits for the winner's public key. A secret key that
    never gets one (its writer died) is replaced by a new pair: ML-DSA public keys are not derived from the secret
    key here, so the pair is regenerated, never half-reused."""
    # Raw key files are illustrative: persist the ML-DSA-65 key the same way this repository persists its EC key.
    pk_path, sk_path = key_path + ".mldsa65.pub", key_path + ".mldsa65"
    if not os.path.exists(pk_path) and create:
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
    if not os.path.exists(pk_path):
        return None
    with open(pk_path, "rb") as f, open(sk_path, "rb") as g:
        return f.read(), g.read()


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
