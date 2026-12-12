"""Crypto provider for Python migration output: `pqcrypto` (default) or `openssl`.

`pqcrypto` binds PQClean. It is not CMVP-validated. `openssl` emits code that calls ML-DSA and
ML-KEM through pyca/cryptography (>= 46), which runs on OpenSSL. If that OpenSSL loads a FIPS
140-3 validated provider, the PQC operations run inside the validated module. Whether they do
depends on how the deployment builds and configures OpenSSL (cryptography's own wheels bundle an
OpenSSL without a FIPS module). Aegis neither checks nor claims validation.

Templates import `ml_dsa_NN` / `ml_kem_NNN` from pqcrypto and call keygen/sign/verify or
keygen/encaps/decaps on them. For `openssl`, `render` replaces that import with a small adapter
class of the same name and call shape, so the rest of the template is unchanged. Secret keys
become the FIPS 204 / FIPS 203 seeds (32 / 64 bytes), so keys do not move between providers.
cryptography has no ML-KEM-512, so `openssl` with an L1 key exchange is refused.

Go and Rust output is not affected: circl and the RustCrypto crates have no FIPS provider hook.
Pair Rust with `aws-lc-rs` (already an allowed dependency) by hand if a validated module is needed."""
from __future__ import annotations

import re

DEFAULT = "pqcrypto"
PROVIDERS = ("pqcrypto", "openssl")
CRYPTOGRAPHY_MIN = "46.0.0"
_KEMS = ("768", "1024")  # ML-KEM sizes pyca/cryptography provides

_DSA = '''from cryptography.hazmat.primitives.asymmetric import mldsa as _mldsa
class ml_dsa_{n}:
    """ML-DSA-{n} through pyca/cryptography on OpenSSL (a FIPS provider if the OpenSSL build loads one).
    Secret key bytes are the 32-byte FIPS 204 seed."""
    @staticmethod
    def keygen():
        k = _mldsa.MLDSA{n}PrivateKey.generate()
        return k.public_key().public_bytes_raw(), k.private_bytes_raw()
    @staticmethod
    def sign(sk, msg): return _mldsa.MLDSA{n}PrivateKey.from_seed_bytes(bytes(sk)).sign(bytes(msg))
    @staticmethod
    def verify(pk, msg, sig):  # raises InvalidSignature on a bad signature
        _mldsa.MLDSA{n}PublicKey.from_public_bytes(bytes(pk)).verify(bytes(sig), bytes(msg)); return True
'''

_KEM = '''from cryptography.hazmat.primitives.asymmetric import mlkem as _mlkem
class ml_kem_{n}:
    """ML-KEM-{n} through pyca/cryptography on OpenSSL (a FIPS provider if the OpenSSL build loads one).
    Secret key bytes are the 64-byte FIPS 203 seed."""
    @staticmethod
    def keygen():
        k = _mlkem.MLKEM{n}PrivateKey.generate()
        return k.public_key().public_bytes_raw(), k.private_bytes_raw()
    @staticmethod
    def encaps(pk):
        ss, ct = _mlkem.MLKEM{n}PublicKey.from_public_bytes(bytes(pk)).encapsulate()
        return ct, ss
    @staticmethod
    def decaps(sk, ct): return _mlkem.MLKEM{n}PrivateKey.from_seed_bytes(bytes(sk)).decapsulate(bytes(ct))
'''

_DSA_IMPORT = re.compile(r"^from pqcrypto\.sign import ml_dsa_(\d+)\n", re.MULTILINE)
_KEM_IMPORT = re.compile(r"^from pqcrypto\.kem import ml_kem_(\d+)\n", re.MULTILINE)


def check(provider: str) -> str:
    if provider not in PROVIDERS:
        raise ValueError("crypto provider must be one of %s, not %r" % (", ".join(PROVIDERS), provider))
    return provider


def render(text: str, provider: str) -> str:
    """Python template `text` (already rendered for its level) for `provider`. Identity for pqcrypto."""
    if check(provider) == DEFAULT:
        return text

    def kem(m):
        if m.group(1) not in _KEMS:
            raise ValueError(f"the openssl provider has no ML-KEM-{m.group(1)} (pyca/cryptography offers "
                             f"{', '.join('ML-KEM-' + k for k in _KEMS)}); use --crypto-provider pqcrypto")
        return _KEM.format(n=m.group(1))

    text = _DSA_IMPORT.sub(lambda m: _DSA.format(n=m.group(1)), text)
    return _KEM_IMPORT.sub(kem, text)


def task_note(provider: str) -> str:
    """Appended to a policy's task for the model: which library the migrated code must use."""
    if check(provider) == DEFAULT:
        return ""
    return (" In Python, use pyca/cryptography (>= %s; `cryptography.hazmat.primitives.asymmetric.mldsa` / `mlkem`) for "
            "ML-DSA and ML-KEM, not pqcrypto, so the operations run on the deployment's OpenSSL (a FIPS "
            "provider where one is configured)." % CRYPTOGRAPHY_MIN)
