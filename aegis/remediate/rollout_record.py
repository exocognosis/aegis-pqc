"""Signed rollout record (bundle format 1.3) and the PR section generated from it."""
from .. import rollout_helper
from ..data import aegis_pqc_rollout
from ..data.aegis_pqc_rollout import DEFAULT, MODES, SETTING
from ..inference.port import STAGED_SIG_POLICIES
from ..scope import STAGED_POLICIES, STAGED_POLICY
from .workitems import policy_by_id

NOTICE = ("Staged rollout: a SHIP at the default mode (accept-both) means no PQC protection until signers move "
          "to sign-hybrid.")

_STEPS = [
    "Deploy this change to every signer and verifier (default accept-both: no behaviour change for classical).",
    "Publish each signer's ML-DSA-65 public key (pqc_public_key_bytes()) to every verifier of its signatures, via AEGIS_PQC_PEER_KEYS or the constructor argument.",
    "When every verifier runs accept-both and holds the key: set sign-hybrid on signers.",
    "When no classical signature still in circulation can be valid (longest token/signature lifetime has passed): set hybrid-only everywhere.",
    "Later: run the cleanup patch to remove the classical paths (phase 2).",
]
KNOWN_LIMIT = ("Known limit: the shape check does not see a slot-passed public method called directly from outside "
               "the module; review direct calls to PQC sign/verify wrappers.")
_RISKS = [
    "Signature size grows from 64 B to about 3.4 KB; check header, cookie and message size limits before sign-hybrid.",
    "In classical, accept-both and sign-hybrid, a classical-only signature is accepted (downgrade window).",
]

# RSA and ECDSA (design 2026-12-11 section 8): same schema, their own sizes and peer-key file key.
_SIG_STEPS = _STEPS[:1] + [
    "Publish each signer's ML-DSA-65 public key (pqc_public_key_bytes()) to every verifier of its signatures, via "
    "AEGIS_PQC_PEER_KEYS (keyed by the SHA-256 hex of the signer's DER SubjectPublicKeyInfo) or the constructor "
    "argument.",
] + _STEPS[2:]
_SIZE_RSA = ("Signature size grows from 256 B (RSA-2048) to about 3.6 KB, and from 512 B (RSA-4096) to about 3.8 KB; "
             "check header, cookie and message size limits before sign-hybrid.")
_SIZE_ECDSA = ("Signature size grows from about 72 to 139 B (DER ECDSA, by curve) to about 3.4 KB; check header, "
               "cookie and message size limits before sign-hybrid.")
_TEXT = {  # policy id -> (steps, risks); None is the Ed25519 text (records made before policies had their own)
    None: (_STEPS, _RISKS),
    "ED25519 -> HYBRID-ED25519-MLDSA65": (_STEPS, _RISKS),
    "RSA -> HYBRID-RSA-MLDSA65": (_SIG_STEPS, [_SIZE_RSA] + _RISKS[1:]),
    "ECDSA -> HYBRID-ECDSA-MLDSA65": (_SIG_STEPS, [_SIZE_ECDSA] + _RISKS[1:]),
}


def check_policy_ids(staged=STAGED_POLICIES, text=None, sig_policies=STAGED_SIG_POLICIES) -> None:
    """The policy ids written out by hand here and in aegis/inference/port.py must stay in step with the scope and the
    policy registry: every staged Python signature policy has rollout text (or is the Ed25519 default), and every
    STAGED_SIG_POLICIES id names a registered policy. Raises RuntimeError (not assert: -O must not skip it)."""
    text = _TEXT if text is None else text
    missing = sorted(p for p in staged if p not in text and p != STAGED_POLICY)
    if missing:
        raise RuntimeError(f"no staged rollout text for policies {missing} (aegis/remediate/rollout_record.py)")
    unknown = sorted(p for p in sig_policies if policy_by_id(p) is None)
    if unknown:
        raise RuntimeError(f"unknown policy ids {unknown} in aegis.inference.port.STAGED_SIG_POLICIES")


check_policy_ids()


def record(strategy: str, helper_rel: str | None, policy_id: str | None = None) -> dict:
    if strategy != "staged":
        return {"strategy": "cutover"}
    if policy_id not in _TEXT:
        raise ValueError(f"no staged rollout text for policy {policy_id!r}")
    steps, risks = _TEXT[policy_id]
    return {"strategy": "staged", "setting": SETTING, "modes": list(MODES),
            "default": DEFAULT, "protection_at_default": "none",
            "helper": {"file": helper_rel, "version": aegis_pqc_rollout.HELPER_VERSION, "sha3": rollout_helper.SHA3},
            "steps": list(steps), "risks": list(risks)}


def pr_section(rec: dict) -> str:
    if rec.get("strategy") != "staged":
        return "## Rollout\n\nRollout: cutover (hard switch)\n"
    out = ["## Rollout", "",
           f"Staged rollout, controlled by `{rec['setting']}` (default `{rec['default']}`; "
           f"protection at the default: **{rec['protection_at_default']}**).", "",
           "| Mode | Meaning |", "|---|---|",
           "| `classical` | classical signatures only |",
           "| `accept-both` | sign classical, accept classical or hybrid (default) |",
           "| `sign-hybrid` | sign hybrid, accept classical or hybrid |",
           "| `hybrid-only` | sign and accept hybrid only |", "", "Steps:", ""]
    out += [f"{i}. {s}" for i, s in enumerate(rec["steps"], 1)]
    out += ["", "Risks:", ""] + [f"- {r}" for r in rec["risks"]]
    h = rec["helper"]
    out += ["", f"Helper: `{h['file']}` (version {h['version']}, sha3 `{h['sha3']}`)", "", KNOWN_LIMIT, ""]
    return "\n".join(out)
