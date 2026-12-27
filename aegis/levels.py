"""NIST security levels for migration output: L1, L3 (default) and L5.

Templates and policy text are written once at L3 (ML-DSA-65, ML-KEM-768). `render` rewrites the
parameter-set names and sizes for another level; at L3 it returns the text unchanged, so default
output stays byte-identical. The classical halves (Ed25519, X25519) do not change with the level.

L5 selects NIST category 5 parameter sets (ML-DSA-87, ML-KEM-1024), the sizes CNSA 2.0 names. A
hybrid with Ed25519 or X25519 is not itself CNSA 2.0 compliant, since those curves are not CNSA
algorithms. The hybrid signature header does not name the parameter set: a verifier at a different
level rejects the signature, it does not misread it.

Aegis's own signing (attestations, DSSE, re-anchors, fleet keys) is not affected by the level."""
from __future__ import annotations

import re

DEFAULT = "L3"
LEVELS = {
    "L1": {"dsa": "44", "kem": "512", "dsa_sig": 2420, "dsa_pk": 1312, "kem_ct": 768, "kem_pk": 800},
    "L3": {"dsa": "65", "kem": "768", "dsa_sig": 3309, "dsa_pk": 1952, "kem_ct": 1088, "kem_pk": 1184},
    "L5": {"dsa": "87", "kem": "1024", "dsa_sig": 4627, "dsa_pk": 2592, "kem_ct": 1568, "kem_pk": 1568},
}


def check(level: str) -> str:
    if level not in LEVELS:
        raise ValueError("security level must be one of %s, not %r" % (", ".join(LEVELS), level))
    return level


def algorithms(level: str) -> dict:
    p = LEVELS[check(level)]
    return {"signature": f"ML-DSA-{p['dsa']}", "kem": f"ML-KEM-{p['kem']}"}


def render(text: str, level: str) -> str:
    """`text`, written at L3, rewritten for `level`. Identity at L3."""
    if check(level) == DEFAULT:
        return text
    src, dst = LEVELS[DEFAULT], LEVELS[level]
    d, k = dst["dsa"], dst["kem"]
    subs = [
        # ML-DSA spellings: Python module, Rust type, Go package, prose, seed labels, Rust size literal
        (r"ml_dsa_65", f"ml_dsa_{d}"), (r"MlDsa65", f"MlDsa{d}"), (r"mldsa65", f"mldsa{d}"),
        (r"ML-DSA-65", f"ML-DSA-{d}"), (r"ML_DSA_65", f"ML_DSA_{d}"), (r"ml-dsa-65", f"ml-dsa-{d}"), (r"MLDSA65", f"MLDSA{d}"),
        (rf"\b{src['dsa_sig']}\b", str(dst["dsa_sig"])), (rf"\b{src['dsa_pk']}\b", str(dst["dsa_pk"])),
        # ML-KEM spellings and the ciphertext length
        (r"ml_kem_768", f"ml_kem_{k}"), (r"ML-KEM-768", f"ML-KEM-{k}"), (r"MLKEM768", f"MLKEM{k}"), (r"MlKem768", f"MlKem{k}"),
        (rf"\b{src['kem_ct']}\b", str(dst["kem_ct"])), (rf"\b{src['kem_pk']}\b", str(dst["kem_pk"])),
        # Go crypto/mlkem suffixes: GenerateKey768, DecapsulationKey768, CiphertextSize768
        (r"(?<=Key)768\b|(?<=Size)768\b", k),
        # X-Wing is defined for ML-KEM-768 + X25519 only
        (r"X-Wing ordering", "X-Wing-style ordering"),
    ]
    for pat, rep in subs:
        text = re.sub(pat, rep, text)
    return text
