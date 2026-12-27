"""Crypto backend of migration output: which library the emitted ML-DSA / ML-KEM code calls, per language.

  Python  `pqcrypto` (default) binds PQClean: for standalone verification and prototyping, not CMVP-validated.
          `pyca` (also spelled `openssl`) emits pyca/cryptography >= 48, which runs on OpenSSL 3.5+ or AWS-LC.
  Go      `stdlib` (default) emits crypto/mldsa (Go 1.27+) and crypto/mlkem, part of the Go Cryptographic Module.
          `circl` emits cloudflare/circl for ML-DSA, for modules that cannot move to Go 1.27 yet.
  Rust    `rustcrypto` (default) emits the ml-dsa crate. `aws-lc-rs` emits AWS-LC, with a `fips` cargo feature.

pyca, stdlib and aws-lc-rs are FIPS-capable: the same code runs inside a FIPS 140-3 module when the deployment builds
and configures one (GOFIPS140 for Go, the `fips` feature for aws-lc-rs, an OpenSSL FIPS provider for pyca, whose own
wheels ship none). Aegis neither checks nor claims validation.

A selection is one string: the non-default backends joined by commas ("openssl", "openssl,circl"), or DEFAULT when
every language uses its default. `check` normalizes it.

Python templates import `ml_dsa_NN` / `ml_kem_NNN` from pqcrypto and call keygen/sign/verify or keygen/encaps/decaps
on them. For `openssl`, `render` replaces that import with a small adapter class of the same name and call shape, so
the rest of the template is unchanged. Secret keys become the FIPS 204 / FIPS 203 seeds (32 / 64 bytes), so keys do not
move between Python backends. cryptography has no ML-KEM-512, so `openssl` with an L1 key exchange is refused."""
from __future__ import annotations

import re

from . import levels
from .go_template import HYBRID_GO, HYBRID_GO_CIRCL
from .rs_kex_template import HYBRID_KEX_RS
from .rs_template import HYBRID_RS, HYBRID_RS_AWSLC

DEFAULT = "pqcrypto"
BACKENDS = {"Python": ("pqcrypto", "openssl"), "Go": ("stdlib", "circl"), "Rust": ("rustcrypto", "aws-lc-rs")}
ALIASES = {"pyca": "openssl"}
PROVIDERS = BACKENDS["Python"]
NAMES = ("pqcrypto", "pyca", "openssl", *BACKENDS["Go"], *BACKENDS["Rust"])
CRYPTOGRAPHY_MIN = "48.0.0"  # the first release whose PyPI wheels (OpenSSL 3.5+) have ML-DSA and ML-KEM
GO_STDLIB_MIN = {"crypto/mldsa": "1.27.0", "crypto/mlkem": "1.24.0"}
AWS_LC_RS = "1.20"
_SWAP = {(HYBRID_GO, "circl"): HYBRID_GO_CIRCL, (HYBRID_RS, "aws-lc-rs"): HYBRID_RS_AWSLC}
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
    """The canonical form of a selection such as "pyca,circl". ValueError for an unknown name or two for one language."""
    names = [ALIASES.get(n, n) for n in (x.strip() for x in str(provider).split(","))]
    chosen = {}
    for n in names:
        lang = next((k for k, v in BACKENDS.items() if n in v), None)
        if lang is None:
            raise ValueError("crypto backend must be one of %s, not %r" % (", ".join(NAMES), n))
        if chosen.setdefault(lang, n) != n:
            raise ValueError(f"two crypto backends for {lang}: {chosen[lang]} and {n}")
    return ",".join(chosen[k] for k, v in BACKENDS.items() if chosen.get(k, v[0]) != v[0]) or DEFAULT


def for_language(provider: str, language: str) -> str:
    """The backend a selection means for one language."""
    names = check(provider).split(",")
    known = BACKENDS.get(language, ())
    return next((n for n in names if n in known), known[0] if known else "")


def render(text: str, provider: str) -> str:
    """Python template `text` (already rendered for its level) for `provider`. Identity for pqcrypto."""
    if for_language(provider, "Python") == DEFAULT:
        return text

    def kem(m):
        if m.group(1) not in _KEMS:
            raise ValueError(f"the openssl provider has no ML-KEM-{m.group(1)} (pyca/cryptography offers "
                             f"{', '.join('ML-KEM-' + k for k in _KEMS)}); use --crypto-backend pqcrypto")
        return _KEM.format(n=m.group(1))

    text = _DSA_IMPORT.sub(lambda m: _DSA.format(n=m.group(1)), text)
    return _KEM_IMPORT.sub(kem, text)


def source(language: str, text: str, level: str, provider: str) -> str:
    """A shipped L3 template for one language, level and backend selection."""
    if text == HYBRID_KEX_RS and for_language(provider, language) == "aws-lc-rs":
        raise ValueError("no aws-lc-rs example for the secp256k1 key exchange; use the default Rust backend (ml-kem)")
    out = levels.render(_SWAP.get((text, for_language(provider, language)), text), level)
    if language == "Go" and re.search(r"\bmlkem\.\w*Key512\b", out):
        raise ValueError("Go crypto/mlkem has no ML-KEM-512; use security level L3 or L5")
    return render(out, provider) if language == "Python" else out


def go_minimum(sources) -> str | None:
    """The lowest `go` directive the Go sources need for the post-quantum standard library packages they import."""
    need = [v for pkg, v in GO_STDLIB_MIN.items() if any(f'"{pkg}"' in s for s in sources)]
    return max(need, key=lambda v: tuple(map(int, v.split(".")))) if need else None


def task_note(provider: str) -> str:
    """Appended to a policy's task for the model: which library the migrated code must use, off the defaults."""
    out = ""
    if for_language(provider, "Python") == "openssl":
        out += (" In Python, use pyca/cryptography (>= %s; `cryptography.hazmat.primitives.asymmetric.mldsa` / `mlkem`) "
                "for ML-DSA and ML-KEM, not pqcrypto, so the operations run on the deployment's OpenSSL (a FIPS "
                "provider where one is configured)." % CRYPTOGRAPHY_MIN)
    if for_language(provider, "Go") == "circl":
        out += " In Go, use github.com/cloudflare/circl for ML-DSA, not the standard library crypto/mldsa."
    if for_language(provider, "Rust") == "aws-lc-rs":
        out += (" In Rust, use the aws-lc-rs crate (%s; `aws_lc_rs::signature`) for ML-DSA, not the ml-dsa crate, so the "
                "operations run in AWS-LC (its FIPS module with the crate's `fips` feature)." % AWS_LC_RS)
    return out
