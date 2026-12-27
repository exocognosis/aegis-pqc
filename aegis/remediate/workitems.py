"""Turn a scan inventory into migration work items.

A work item is one migration unit: the findings of one policy in one directory of one language. Each policy
declares its preconditions (accepted rule ids, languages, required evidence, forbidden context flags, and the exact
code patterns it can migrate), the task, the seed examples taken from the proven pattern families, and the
dependencies a patch may add. `policy_definition` is the canonical form whose SHA3-256 is signed into bundles
(format 1.2), so no precondition, pattern, example or dependency can change without changing a signed hash.

Planning never silently drops a finding: findings that cannot become work (no policy for the rule, test files,
mentions in comments/docstrings, code that is already hybrid) are returned by `plan` as `unplanned` with a reason. Unsupported languages ARE
planned, and the eligibility check (aegis/remediate/eligibility.py) HOLDs them before any model call."""
from __future__ import annotations

import hashlib
import json
import os
import re
import tomllib
from dataclasses import dataclass, replace

from .. import levels, providers
from ..findings import is_test_path as _is_test_path
from ..suppress import silenced
from ..go_template import HYBRID_GO, HYBRID_KEX_GO
from ..hybrid_template import HYBRID_SIGNER
from ..kex_template import HYBRID_KEX
from ..rs_kex_template import HYBRID_KEX_RS
from ..rs_template import HYBRID_RS
from ..sig_templates import HYBRID_ECDSA, HYBRID_RSA
from ..tls_template import HELPER as TLS_HELPER, HELPER_PATH

# Approved dependencies per ecosystem (spec §11 decision 3, tiers 1 and 2).
ALLOWED_DEPS = {
    "Python": ("pqcrypto", "cryptography"),
    "Go": ("github.com/cloudflare/circl",),
    "Rust": ("ml-dsa", "ml-kem", "sha2", "sha3", "aws-lc-rs"),
}


@dataclass(frozen=True)
class Pattern:
    """An exact code construct a policy can migrate. `match` is applied to the finding's matched_text."""
    id: str
    language: str
    description: str
    match: str

    def matches(self, text: str) -> bool:
        return re.search(self.match, text) is not None


DEFAULT_FORBIDDEN_FLAGS = ("test", "comment", "unlexed", "already_hybrid", "wire_identifier")


@dataclass(frozen=True)
class Policy:
    id: str
    rule: str
    task: str
    examples: dict  # language -> (example path, example source)
    patterns: tuple = ()
    required_evidence: tuple = ("code",)
    # The bar an ANCHOR must meet (scanner P0 evidence and confidence, aegis/findings.py): the anchor's evidence must
    # include these and its confidence must be at least min_confidence. A finding that matches a pattern but misses
    # the bar fails the preconditions (the item HOLDs, no model call): it is never quietly demoted to a companion.
    anchor_evidence: tuple = ("code", "import_resolved")
    min_confidence: float = 0.8
    # Findings carrying any of these flags are never eligible. "test", "comment" and "already_hybrid" findings are
    # not planned at all; "unlexed" and "wire_identifier" findings are planned and then HOLD the item (a wire
    # identifier is never rewritten as a companion: the item HOLDs on a precondition, not on model refusal).
    forbidden_flags: tuple = DEFAULT_FORBIDDEN_FLAGS
    # Companion findings ride along with an item that has at least one anchor (a code finding matching one of the
    # patterns): code with no matching pattern (a class named after the algorithm, a registry dict) or a string
    # literal carrying one of these flags (an algorithm-name default, a key file name). An item with no anchor HOLDs.
    companion_flags: tuple = ("string_literal",)
    # NIST security level of the output (aegis/levels.py). Policies are written at L3; at_level renders the task
    # and examples for another level and keeps the id, so scope files still name the policy.
    security_level: str = levels.DEFAULT
    # Crypto backends of the output off the per-language defaults (aegis/providers.py).
    crypto_provider: str = providers.DEFAULT
    # Dependencies a patch may add, when the policy has its own list; None means ALLOWED_DEPS for the language.
    dependencies: tuple | None = None
    # Only findings the scanner gave this usage ("key-agreement"); "" takes every finding of the rule.
    usage: str = ""
    # Where a patch may write: "directory" (the item's own) or "workspace" (the .rs files of its Cargo workspace, at most
    # max_patch_files of them), for a change that both ends of a protocol and the messages between them need.
    reach: str = "directory"
    max_patch_files: int = 0

    @property
    def size_rule(self) -> str:
        """The key of this policy's artifact sizes (aegis/size_budget.py)."""
        return "ECDH_SECP256K1" if self.usage == "key-agreement" else self.rule

    def at_level(self, level: str, provider: str = providers.DEFAULT) -> "Policy":
        provider = providers.check(provider)
        if levels.check(level) == self.security_level and provider == self.crypto_provider:
            return self
        return replace(self, task=levels.render(self.task, level) + providers.task_note(provider),
                       security_level=level, crypto_provider=provider,
                       examples={k: (path, providers.source(k, src, level, provider)) for k, (path, src) in self.examples.items()})

    @property
    def accepted_rules(self) -> tuple:
        return (self.rule,)

    @property
    def languages(self) -> tuple:
        return tuple(sorted(self.examples))

    def pattern_for(self, language: str, text: str):
        return next((p for p in self.patterns if p.language == language and p.matches(text)), None)


_PY_ED_IMPORT = r"\bcryptography\.hazmat\.primitives\.asymmetric(?:\.ed25519\b|\s+import\s+.*\bed25519\b)"
_PY_X_IMPORT = r"\bcryptography\.hazmat\.primitives\.asymmetric(?:\.x25519\b|\s+import\s+.*\bx25519\b)"
_PY_RSA_IMPORT = (r"\bcryptography\.hazmat\.primitives\.asymmetric"
                  r"(?:\.(?:rsa|padding)\b|\s+import\s+.*\b(?:rsa|padding)\b)")
_PY_EC_IMPORT = r"\bcryptography\.hazmat\.primitives\.asymmetric(?:\.ec\b|\s+import\s+.*\bec\b)"
# RSA/ECDSA (design 2026-12-11 section 2): sites that are not a signature, sit in an externally fixed format, sign a
# prehashed digest, use secp256k1, share a file with another signature scheme or come from a library other than
# pyca/cryptography HOLD before any model call.
_SIG_FLAGS = DEFAULT_FORBIDDEN_FLAGS + (
    "non_signature", "external_format", "prehashed", "curve_secp256k1", "mixed_signature", "non_pyca")

POLICIES = (
    Policy("ED25519 -> HYBRID-ED25519-MLDSA65", "ED25519",
           "Migrate Ed25519 signing and verification to hybrid Ed25519 + ML-DSA-65 (FIPS 204): sign with both, "
           "accept only if both verify, preserve the public API, and persist the ML-DSA-65 key the same way the "
           "Ed25519 key is persisted.",
           {"Python": ("example/hybrid_signer.py", HYBRID_SIGNER), "Go": ("example/hybrid.go", HYBRID_GO),
            "Rust": ("example/hybrid.rs", HYBRID_RS)},
           patterns=(
               Pattern("PY-ED25519-001", "Python",
                       "pyca/cryptography Ed25519: import of the ed25519 module or use of "
                       "Ed25519PrivateKey / Ed25519PublicKey",
                       _PY_ED_IMPORT + r"|\b(?:ed25519\.)?Ed25519(?:PrivateKey|PublicKey)\b"),
               Pattern("GO-ED25519-001", "Go", "Go standard library crypto/ed25519 import or ed25519.* API",
                       r"\"crypto/ed25519\"|\bed25519\.(?:Sign|Verify|GenerateKey|NewKeyFromSeed|PrivateKey|"
                       r"PublicKey|SeedSize|SignatureSize|PublicKeySize|PrivateKeySize)\b"),
               Pattern("RS-ED25519-001", "Rust", "ed25519-dalek crate use", r"\bed25519_dalek\b"),
           )),
    Policy("X25519 -> HYBRID-X25519-MLKEM768", "ECDH_X25519",
           "Migrate X25519 key agreement to hybrid X25519 + ML-KEM-768 (FIPS 203): both secrets feed one combiner "
           "that also binds the ciphertext and recipient key; remove the classical-only path; preserve the public "
           "API; persist the ML-KEM-768 key the same way the X25519 key is persisted.",
           {"Python": ("example/hybrid_kex.py", HYBRID_KEX)},
           patterns=(
               Pattern("PY-X25519-001", "Python",
                       "pyca/cryptography X25519: import of the x25519 module or use of "
                       "X25519PrivateKey / X25519PublicKey",
                       _PY_X_IMPORT + r"|\b(?:x25519\.)?X25519(?:PrivateKey|PublicKey)\b"),
           )),
    # Go has its own X25519 policy: a language added to the Python one would change that policy's signed hash.
    Policy("X25519 -> HYBRID-X25519-MLKEM768 (Go)", "ECDH_X25519",
           "Migrate X25519 key agreement to hybrid X25519 + ML-KEM-768 (FIPS 203) with the standard library's "
           "crypto/mlkem: both secrets feed one combiner that also binds the ephemeral and recipient keys; remove the "
           "classical-only path; preserve the rest of the public API; persist the ML-KEM-768 seed the same way the "
           "X25519 key is persisted.",
           {"Go": ("example/hybrid_kex.go", HYBRID_KEX_GO)},
           patterns=(
               Pattern("GO-X25519-001", "Go", "Go standard library crypto/ecdh on X25519: ecdh.X25519() (the NIST curves are not covered)",
                       r"\becdh\.X25519\(\)"),
           )),
    Policy("RSA -> HYBRID-RSA-MLDSA65", "RSA_KEYGEN",
           "Migrate RSA signing and verification to hybrid RSA + ML-DSA-65 (FIPS 204) through the rollout helper: "
           "sign with both the RSA key and ML-DSA-65, keep the classical padding and hash exactly as they were, "
           "preserve the public API, and persist the ML-DSA-65 key the same way the RSA key is persisted.",
           {"Python": ("example/hybrid_rsa_signer.py", HYBRID_RSA)},
           patterns=(
               Pattern("PY-RSA-SIG-001", "Python",
                       "pyca/cryptography RSA signatures: import of the rsa or padding module, use of "
                       "RSAPrivateKey / RSAPublicKey, or padding.PSS / padding.PKCS1v15",
                       _PY_RSA_IMPORT + r"|\b(?:rsa\.)?RSA(?:PrivateKey|PublicKey)\b|\bpadding\.(?:PSS|PKCS1v15)\b"),
           ),
           forbidden_flags=_SIG_FLAGS),
    Policy("ECDSA -> HYBRID-ECDSA-MLDSA65", "ECDSA",
           "Migrate ECDSA signing and verification to hybrid ECDSA + ML-DSA-65 (FIPS 204) through the rollout "
           "helper: sign with both the EC key and ML-DSA-65, keep the classical curve and hash exactly as they "
           "were, preserve the public API, and persist the ML-DSA-65 key the same way the EC key is persisted.",
           {"Python": ("example/hybrid_ecdsa_signer.py", HYBRID_ECDSA)},
           patterns=(
               Pattern("PY-ECDSA-001", "Python",
                       "pyca/cryptography ECDSA: import of the ec module, ec.ECDSA(...), or use of "
                       "EllipticCurvePrivateKey / EllipticCurvePublicKey",
                       _PY_EC_IMPORT + r"|\bec\.ECDSA\(|\b(?:ec\.)?EllipticCurve(?:PrivateKey|PublicKey)\b"),
           ),
           forbidden_flags=_SIG_FLAGS),
    # The scanner's rule for the curve is ECDSA; `usage` keeps signatures out (they HOLD: no Rust ECDSA policy).
    Policy("ECDH-SECP256K1 -> HYBRID-SECP256K1-MLKEM768 (Rust)", "ECDSA",
           "Migrate this secp256k1 key exchange to a hybrid with ML-KEM-768 (FIPS 203). Keep the secp256k1 exchange, "
           "encapsulate to a fresh ML-KEM-768 key of the same recipient beside it, and derive the key from both secrets, "
           "with no path left that uses the secp256k1 secret alone. Add, do not replace: leave the EC key fields, "
           "parameters and encodings as they are, and carry the ML-KEM-768 encapsulation key and ciphertext as bytes in "
           "new fields and parameters next to them, through every message that carries the EC keys. Name these values "
           "ml_kem_pk, ml_kem_ct and ml_kem_ss. Wherever the code signs, hashes or attests an ephemeral EC key, cover the "
           "ML-KEM value that travels with it too: add a new function with its own label for that and call it instead, "
           "and leave the old function and its fixed digests unchanged. Refuse a message without a valid ML-KEM value. "
           "Unit tests inside the source files may get new setup, but every existing test and assertion stays; a call or "
           "struct inside an assertion may only gain an argument or field named after the ML-KEM value it carries. Decline if the other side of the exchange is software outside this repository.",
           {"Rust": ("example/hybrid_kex.rs", HYBRID_KEX_RS)},
           patterns=(
               Pattern("RS-ECDH-SECP256K1-001", "Rust",
                       "secp256k1 crate ECDH: import of ecdh / SharedSecret, or SharedSecret::new(...)",
                       r"\bsecp256k1::(?:\{.*)?\becdh\b|\bSharedSecret::new\s*\("),
           ),
           forbidden_flags=DEFAULT_FORBIDDEN_FLAGS + ("external_peer",),
           usage="key-agreement", reach="workspace", max_patch_files=16),
)


# Policies carried out by a fixed template without a model (aegis/remediate/tls_run.py). They are not in POLICIES, so
# they never become work items: `aegis remediate` runs them as its TLS step (aegis/remediate/tls_step.py).
TLS_POLICY = Policy(
    "TLS-KEX -> HYBRID-X25519MLKEM768 (Rust rustls)", "TLS_CLASSICAL",
    "Make the crate's outgoing TLS prefer the hybrid X25519MLKEM768 key exchange (FIPS 203) through rustls and "
    "aws-lc-rs, keep classical groups as fallback, and keep certificate checking against the system trust store. "
    "Server and client authentication stay classical.",
    {"Rust": ("src/" + HELPER_PATH, TLS_HELPER)},
    patterns=(
        Pattern("RS-TLS-PREFER-001", "Rust",
                "rustls with aws-lc-rs and without prefer-post-quantum: the hybrid group is listed last and no key share is "
                "sent for it", r"^rustls\s*="),
        Pattern("RS-TLS-WEBSOCKET-001", "Rust",
                "tokio-tungstenite with native-tls or rustls-tls-native-roots, used through connect_async",
                r"^tokio-tungstenite\s*="),
    ),
    required_evidence=(), anchor_evidence=("manifest_tls_feature",),
    dependencies=("rustls", "rustls-native-certs", "tokio-tungstenite"))
TEMPLATE_POLICIES = (TLS_POLICY,)


def policy_by_id(pid: str) -> Policy | None:
    return next((p for p in POLICIES + TEMPLATE_POLICIES if p.id == pid), None)


def policy_definition(p: Policy, language: str, rollout: str = "cutover") -> dict:
    """Everything that decides eligibility or shapes a patch for one language. Its hash is signed (format 1.2).
    Per language, so editing the Go example does not change the hash of the Python policy.
    The rollout strategy is always part of it (staged and cutover are different policies)."""
    return {
        "id": p.id,
        "language": language,
        "accepted_rules": list(p.accepted_rules),
        "languages": list(p.languages),
        "required_evidence": list(p.required_evidence),
        "anchor_evidence": list(p.anchor_evidence),
        "min_confidence": p.min_confidence,
        "forbidden_flags": list(p.forbidden_flags),
        "companion_flags": list(p.companion_flags),
        "patterns": [{"id": x.id, "language": x.language, "description": x.description, "match": x.match}
                     for x in p.patterns if x.language == language],
        "task": p.task,
        "example": ({"path": p.examples[language][0],
                     "sha3": hashlib.sha3_256(p.examples[language][1].encode()).hexdigest()}
                    if language in p.examples else None),
        "allowed_dependencies": list(ALLOWED_DEPS.get(language, ()) if p.dependencies is None else p.dependencies),
        "rollout": rollout,
        # Only off the default, so every L3 policy hash (and signed record) is unchanged.
        **({"security_level": p.security_level} if p.security_level != levels.DEFAULT else {}),
        **({"crypto_provider": p.crypto_provider} if p.crypto_provider != providers.DEFAULT else {}),
        **({"usage": p.usage} if p.usage else {}),
        **({"reach": p.reach, "max_patch_files": p.max_patch_files} if p.reach != "directory" else {}),
    }


def policy_sha3(p: Policy, language: str, rollout: str = "cutover") -> str:
    return hashlib.sha3_256(json.dumps(policy_definition(p, language, rollout), sort_keys=True, separators=(",", ":"),
                                       ensure_ascii=False).encode()).hexdigest()


@dataclass(frozen=True)
class WorkItem:
    id: str
    policy: Policy
    language: str
    directory: str
    files: tuple[str, ...]
    findings: tuple[str, ...] = ()  # stable finding ids this item migrates

    @property
    def allowed_paths(self) -> tuple[str, ...]:
        return (self.directory + "/",) if self.directory else ("",)


def allowed_paths(item: WorkItem, tree: str) -> tuple[str, ...]:
    """Path prefixes a patch for `item` may write under, in the repository copy `tree`."""
    if item.policy.reach != "workspace":
        return item.allowed_paths
    d = reach_directory(item, tree)
    return (d + "/",) if d else ("",)


def reach_directory(item: WorkItem, tree: str) -> str:
    """The item's directory or, for a workspace reach, the nearest directory at or above it whose Cargo.toml has a
    [workspace] table (without one: the crate's own directory)."""
    if item.policy.reach != "workspace":
        return item.directory
    d, crate = item.directory, None
    while True:
        try:
            with open(os.path.join(tree, d, "Cargo.toml"), "rb") as fh:
                doc = tomllib.load(fh)
        except (OSError, ValueError):
            doc = {}
        if "workspace" in doc:
            return d
        if crate is None and "package" in doc:
            crate = d
        if not d:
            return item.directory if crate is None else crate
        d = os.path.dirname(d)


def _policy_for(f: dict, pols: list):
    """The policy written for this finding's usage and language, else for its language, else the rule's first one (whose
    preconditions then HOLD the item)."""
    fits = [p for p in pols if f["language"] in p.languages and p.usage in ("", f.get("usage"))]
    return next((p for p in fits if p.usage), fits[0] if fits else pols[0] if pols else None)


def plan(inventory: dict, security_level: str = levels.DEFAULT,
         crypto_provider: str = providers.DEFAULT) -> tuple[list[WorkItem], list[dict]]:
    """(work items, unplanned findings with a reason). Every finding is in exactly one of the two.
    security_level renders each item's policy for that NIST level (aegis/levels.py)."""
    levels.check(security_level); providers.check(crypto_provider)
    groups: dict[tuple, dict] = {}
    unplanned = []
    by_rule = {}
    for p in POLICIES:
        for r in p.accepted_rules:
            by_rule.setdefault(r, []).append(p)
    for f in inventory["findings"]:
        pol = _policy_for(f, by_rule.get(f["rule"], []))
        flags = set(f.get("context_flags", ()))
        reason = silenced(f) or ("not code: dependency manifest, TLS configuration or PEM object (inventoried, "
                                 "migrated through code and deployment changes)" if "non_code" in flags else
                                 "no remediation policy for rule " + f["rule"] if not pol else
                  "test file: tests are updated by the item that migrates the code they test" if
                  ("test" in flags or _is_test(f["file"])) else
                  "mention in a comment or docstring, not a usage" if "comment" in flags else
                  "already hybrid: ML-KEM / ML-DSA is used in the same function, class or file" if
                  "already_hybrid" in flags else "computes no key exchange, only carries its keys: the item that migrates "
                  "the exchange may extend this file" if "key_carrier" in flags else None)
        if reason:
            unplanned.append({"id": f.get("id"), "rule": f["rule"], "file": f["file"], "line": f["line"],
                              "reason": reason})
            continue
        key = (pol.id, f["language"], os.path.dirname(f["file"]))
        g = groups.setdefault(key, {"files": set(), "ids": set()})
        g["files"].add(f["file"])
        if f.get("id"):
            g["ids"].add(f["id"])
    items = []
    for (pid, lang, d), g in sorted(groups.items()):
        try:
            pol = policy_by_id(pid).at_level(security_level, crypto_provider)
        except ValueError as e:  # e.g. no ML-KEM-512 in the chosen library
            by_id = {f.get("id"): f for f in inventory["findings"]}
            unplanned += [{"id": i, "rule": by_id[i]["rule"], "file": by_id[i]["file"], "line": by_id[i]["line"],
                           "reason": str(e)} for i in sorted(g["ids"])]
            continue
        digest = hashlib.sha3_256(f"{pid}|{lang}|{d}".encode()).hexdigest()[:8]
        items.append(WorkItem(f"wi-{digest}", pol, lang, d, tuple(sorted(g["files"])), tuple(sorted(g["ids"]))))
    return items, unplanned


def plan_work_items(inventory: dict) -> list[WorkItem]:
    return plan(inventory)[0]


def _is_test(path: str) -> bool:
    return _is_test_path(path)


is_test_path = _is_test
