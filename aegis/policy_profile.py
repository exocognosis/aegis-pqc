"""Compliance policy profiles: `nist-default` and `cnsa-2.0` (the `--policy` flag).

A profile fixes the FIPS 203/204/205 parameter sets Aegis plans, emits, signs with and accepts:

                     nist-default          cnsa-2.0
  key establishment  ML-KEM-768            ML-KEM-1024
  signatures         ML-DSA-65             ML-DSA-87
  long-lived         SLH-DSA-SHA2-128f     SLH-DSA-SHA2-256f (or 256s)
  bundle signer      ML-DSA-65             ML-DSA-87

What `cnsa-2.0` does and does not mean. It enforces PARAMETER SETS. It is not a statement that a system is CNSA 2.0
compliant, for three reasons the reports repeat:
- NSA's CNSA 2.0 suite does not list SLH-DSA. For firmware and software signing it lists ML-DSA-87 and LMS/XMSS
  (SP 800-208). SLH-DSA-SHA2-256s/f is accepted here as the FIPS 205 category 5 set; a National Security System
  needs ML-DSA-87 or LMS/XMSS instead (ADR 0001 decision D2; `cnsa2: false` in core/policy/mode-matrix.json).
- Migration output is a hybrid with Ed25519, X25519, RSA or ECDSA. The classical half is not a CNSA 2.0 algorithm.
  The Core's strict `cnsa2` profile rejects hybrids; this profile records `hybrid: true` and leaves it to the reader.
- Aegis hashes evidence with SHA3-256; CNSA 2.0 names SHA-384 and SHA-512.

`tools/aegis-verify.py` carries its own copy of the allowed sets (it is a single file with no Aegis install);
tests/test_policy_profile.py keeps the two equal and checks them against the Core's mode matrix."""
from __future__ import annotations

import os
import re

from . import levels

DEFAULT = "nist-default"
CNSA2 = "cnsa-2.0"
PROFILES = {
    DEFAULT: {
        "security_level": "L3", "signer": "ML-DSA-65",
        "targets": {"key_establishment": "ML-KEM-768", "signature": "ML-DSA-65", "long_lived": "SLH-DSA-SHA2-128f"},
        "allowed": ("ML-KEM-768", "ML-KEM-1024", "ML-DSA-65", "ML-DSA-87",
                    *(f"SLH-DSA-{h}-{n}{v}" for h in ("SHA2", "SHAKE") for n in (128, 192, 256) for v in "sf")),
    },
    CNSA2: {
        "security_level": "L5", "signer": "ML-DSA-87",
        "targets": {"key_establishment": "ML-KEM-1024", "signature": "ML-DSA-87", "long_lived": "SLH-DSA-SHA2-256f"},
        "allowed": ("ML-KEM-1024", "ML-DSA-87", "SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f"),
    },
}
SLH_NOTE = ("SLH-DSA is a FIPS 205 standard but is not in NSA's CNSA 2.0 suite; for National Security System firmware "
            "and software signing use ML-DSA-87 or LMS/XMSS (SP 800-208)")
HYBRID_NOTE = "hybrid output keeps a classical half (Ed25519, X25519, RSA or ECDSA) that is not a CNSA 2.0 algorithm"


def check(profile: str) -> str:
    if profile not in PROFILES:
        raise ValueError("policy must be one of %s, not %r" % (", ".join(PROFILES), profile))
    return profile


def of(inventory: dict) -> str:
    """The profile an inventory was scanned under (recorded only off the default)."""
    return (inventory.get("policy") or {}).get("profile", DEFAULT)


def resolve_level(profile: str, explicit: str | None = None) -> str:
    """The output security level. Under cnsa-2.0 any other explicit level is a contradiction, never a silent win."""
    level = PROFILES[check(profile)]["security_level"]
    if explicit is None:
        return level
    if profile != DEFAULT and levels.check(explicit) != level:
        raise ValueError(f"--security-level {explicit} contradicts --policy {profile}, which requires {level}")
    return explicit


def render(text: str, profile: str) -> str:
    """Advice text written for the default profile, with this profile's parameter sets. Identity by default."""
    if check(profile) == DEFAULT:
        return text
    return levels.render(text, PROFILES[profile]["security_level"]).replace(
        "SLH-DSA-SHA2-128f", PROFILES[profile]["targets"]["long_lived"])


# ---------------------------------------------------------------- parameter sets named in code
_PRE = r"(?<![A-Za-z])"
_SETS = (
    (re.compile(r"(?i)(?:(?<![a-z])|(?<=x25519)|(?<=r1))ml[-_]?dsa[-_]?(44|65|87)(?!\d)"), "ML-DSA-{0}"),
    (re.compile(r"(?i)(?:(?<![a-z])|(?<=x25519)|(?<=r1))ml[-_]?kem[-_]?(512|768|1024)(?!\d)"), "ML-KEM-{0}"),
    (re.compile(r"(?i)" + _PRE + r"dilithium[-_]?([235])(?!\d)"), "Dilithium{0}"),
    (re.compile(r"(?i)" + _PRE + r"kyber[-_]?(512|768|1024)(?!\d)"), "Kyber{0}"),
    # Go crypto/mlkem names the set by a suffix: mlkem.GenerateKey768, mlkem.CiphertextSize1024.
    (re.compile(r"\bmlkem\.[A-Za-z]+?(768|1024)\b"), "ML-KEM-{0}"),
)
_SLH = re.compile(r"(?i)" + _PRE + r"slh[-_]?dsa[-_]?(sha2|shake)[-_]?(128|192|256)[-_]?([sf])(?![a-z0-9])")


def parameter_sets(line: str) -> list[str]:
    """Canonical names of every post-quantum parameter set a line of code names."""
    out = {fmt.format(m.group(1)) for rx, fmt in _SETS for m in rx.finditer(line)}
    out |= {f"SLH-DSA-{m.group(1).upper()}-{m.group(2)}{m.group(3).lower()}" for m in _SLH.finditer(line)}
    return sorted(out)


def required_for(name: str, profile: str) -> str:
    t = PROFILES[profile]["targets"]
    return (t["key_establishment"] if name.startswith(("ML-KEM", "Kyber")) else
            t["long_lived"] if name.startswith("SLH") else t["signature"])


def usage(cache: dict) -> dict:
    """{parameter set: ["file:line", ...]} over {relative path: (text, character classes)}. Comments, docstrings and
    test files do not count; a file that cannot be lexed is read as code."""
    from .findings import is_test_path
    out: dict[str, list] = {}
    for rel, (text, cls) in sorted(cache.items()):
        path = rel.replace("\\", "/")
        if is_test_path(path):
            continue
        for n, line in enumerate(text.splitlines()):
            row = cls[n] if cls is not None and n < len(cls) else ()
            code = "".join(ch if i >= len(row) or row[i] != "#" else " " for i, ch in enumerate(line))
            for name in parameter_sets(code):
                out.setdefault(name, []).append(f"{path}:{n + 1}")
    return dict(sorted(out.items()))


def evaluate(used: dict, profile: str) -> dict:
    """The inventory's `policy` block: what the profile requires, which sets the code names and which it rejects."""
    allowed = PROFILES[check(profile)]["allowed"]
    return {"profile": profile, "required": dict(PROFILES[profile]["targets"]), "parameter_sets": used,
            "violations": [{"algorithm": a, "required": required_for(a, profile), "sites": s}
                           for a, s in used.items() if a not in allowed]}


_CLASSICAL = re.compile(r"(?i)ed25519|x25519|\brsa\b|\bec\.|ecdsa")


def output_record(root: str, files, profile: str) -> dict:
    """The signed `policy_parameters` field: the parameter sets MEASURED in the migrated files, not assumed from the
    flag, so a patch that emits ML-DSA-65 under cnsa-2.0 cannot carry a clean record. Paths are left out."""
    from .findings import classify
    from .rules import LANGUAGES
    cache, hybrid = {}, False
    for rel in sorted(set(files)):
        lang = LANGUAGES.get(os.path.splitext(rel)[1].lower())
        p = os.path.join(root, rel)
        if lang is None or not os.path.isfile(p):
            continue
        with open(p, encoding="utf-8", errors="ignore") as f:
            text = f.read()
        cache[rel] = (text, classify(text, lang))
        hybrid = hybrid or bool(_CLASSICAL.search(text))
    used = usage(cache)
    return record(sorted(used), profile, bool(used) and hybrid)


def record(sets, profile: str, hybrid: bool) -> dict:
    allowed = PROFILES[check(profile)]["allowed"]
    return {"used": sorted(sets), "violations": sorted(s for s in sets if s not in allowed), "hybrid": hybrid}


def rejection(b: dict, required: str) -> str | None:
    """Why a (signature-checked) bundle does not meet `--require-policy required`, or None. The label alone is never
    enough: the signed parameter sets and the signer's own key are judged against this module's table."""
    from .signing import algorithm_of
    spec = PROFILES[check(required)]
    if b.get("policy_profile") != required:
        return f"bundle policy_profile is {b.get('policy_profile') or 'absent'}, not {required}"
    used = (b.get("policy_parameters") or {}).get("used")
    if not isinstance(used, list) or not used:
        return "bundle records no post-quantum parameter sets (nothing was migrated)"
    bad = [u for u in used if u not in spec["allowed"]]
    if bad:
        return f"parameter set(s) not allowed under {required}: {', '.join(map(str, bad))}"
    from .keystore import unb64
    alg = algorithm_of(unb64((b.get("signature") or {}).get("public_key_b64", "")))
    if alg not in spec["allowed"]:
        return f"bundle is signed with {alg}, not allowed under {required}"
    return None
