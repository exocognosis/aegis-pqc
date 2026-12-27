"""Versioned pilot scope (allow-list) contract.

The engine loads `pilot-v7.json` by default (`pilot-v1.json` to `pilot-v6.json` stay loadable with `--scope`, unchanged) for `aegis remediate` (and anything else that builds an Orchestrator).
Loading is strict and fails closed: unknown keys, unknown policies, patterns or evidence names, or a missing file
are errors, never "allow everything". The scope hash is SHA3-256 over the canonical JSON of the parsed document,
and every key is meaningful, so the scope cannot change without its signed hash changing (bundle format 1.2)."""
from __future__ import annotations

import fnmatch
import hashlib
import json
import os
from dataclasses import dataclass

from ..findings import EVIDENCE

# v2: companions allowed (wire identifiers and already-hybrid code are policy preconditions now), `_vendor/` excluded.
# v3: v2 plus a per-policy rollout strategy ("staged" for the pilot policy).
# v4: v3 plus Rust (RS-ED25519-001, ed25519-dalek; always cutover) now that Rust tests run offline on vendored crates.
# v5: v4 plus Go Ed25519 (GO-ED25519-001; cutover, offline Go module cache) and Python X25519 -> X25519+ML-KEM-768.
# v6: v5 plus staged Python RSA (PY-RSA-SIG-001) and ECDSA (PY-ECDSA-001) signatures.
# v7: v6 plus Rust secp256k1 key exchange (RS-ECDH-SECP256K1-001; cutover, patch may reach the whole Cargo workspace).
DEFAULT_SCOPE = os.path.join(os.path.dirname(__file__), "pilot-v7.json")
PILOT_V5 = os.path.join(os.path.dirname(__file__), "pilot-v5.json")
PILOT_V4 = os.path.join(os.path.dirname(__file__), "pilot-v4.json")
PILOT_V1 = os.path.join(os.path.dirname(__file__), "pilot-v1.json")
# Rust TLS key exchange by fixed template (`aegis tls-hybrid`): its own allow-list, so the pilot scope is unchanged.
RUST_TLS_SCOPE = os.path.join(os.path.dirname(__file__), "rust-tls-v1.json")
# Model qualification measures capability, not the pilot allow-list: every policy, language and pattern, companions on.
# v2 adds the staged rollout for the Ed25519 policy; v1 (cutover everywhere) stays loadable for replaying old books.
QUALIFICATION_SCOPE = os.path.join(os.path.dirname(__file__), "qualification-v2.json")
QUALIFICATION_SCOPE_V1 = os.path.join(os.path.dirname(__file__), "qualification-v1.json")
_KEYS = {"scope", "version", "title", "summary", "policies", "eligibility_evidence", "exclude_paths",
         "max_files_per_item", "verification", "out_of_scope"}
_OPTIONAL_KEYS = {"companions"}  # absent means false, so older scope files keep their hash
_POLICY_KEYS = {"policy", "languages", "patterns"}
_POLICY_OPTIONAL = {"rollout"}  # absent means "cutover", so v1/v2 scope files keep their hash
ROLLOUTS = ("staged", "cutover")
STAGED_POLICY = "ED25519 -> HYBRID-ED25519-MLDSA65"  # kept for existing importers: the Ed25519 id
# The policies that can have a staged rollout (Python signatures only).
STAGED_POLICIES = frozenset({STAGED_POLICY, "RSA -> HYBRID-RSA-MLDSA65", "ECDSA -> HYBRID-ECDSA-MLDSA65"})


class ScopeError(ValueError):
    pass


def canonical_json(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


@dataclass(frozen=True)
class Scope:
    document: dict
    sha3: str
    path: str = ""  # where it was loaded from (not hashed)

    @property
    def id(self) -> str:
        return self.document["scope"]

    @property
    def version(self) -> str:
        return self.document["version"]

    @property
    def companions(self) -> bool:
        """May items carry companion findings (see aegis/remediate/eligibility.py)? Default false."""
        return bool(self.document.get("companions", False))

    def entry(self, policy_id: str) -> dict | None:
        return next((e for e in self.document["policies"] if e["policy"] == policy_id), None)

    def rollout(self, policy_id: str) -> str:
        """Rollout strategy for a policy: "staged" or "cutover" (the default when the entry has no key)."""
        e = self.entry(policy_id)
        return (e or {}).get("rollout", "cutover")

    def strategy(self, policy_id: str, language: str, override: str | None = None) -> str:
        """The rollout strategy that governs one (policy, language): the Python signature policies
        (STAGED_POLICIES: Ed25519, RSA, ECDSA) take the override or the scope's value; every other policy and language is always
        "cutover", whatever the override. The single home of this rule."""
        if language != "Python" or policy_id not in STAGED_POLICIES:
            return "cutover"
        return override or self.rollout(policy_id)

    def excluded(self, path: str) -> str | None:
        p = path.replace("\\", "/")
        return next((g for g in self.document["exclude_paths"] if fnmatch.fnmatchcase(p, g)), None)

    def ref(self, override: bool = False, override_reason: str = "") -> dict:
        """What a run record and a signed bundle (format 1.2) carry about the scope."""
        return {"id": self.id, "version": self.version, "sha3": self.sha3, "override": bool(override),
                "override_reason": override_reason if override else ""}


def _req(cond, msg):
    if not cond:
        raise ScopeError(msg)


def validate(doc: dict) -> None:
    from ..remediate.workitems import policy_by_id
    _req(isinstance(doc, dict), "scope must be a JSON object")
    _req(_KEYS <= set(doc) <= _KEYS | _OPTIONAL_KEYS,
         f"scope keys must be {sorted(_KEYS)} plus optionally {sorted(_OPTIONAL_KEYS)}; got {sorted(doc)}")
    _req(isinstance(doc.get("companions", False), bool), "companions must be true or false")
    for k in ("scope", "version", "title", "summary"):
        _req(isinstance(doc[k], str) and doc[k], f"{k} must be a non-empty string")
    _req(isinstance(doc["max_files_per_item"], int) and doc["max_files_per_item"] > 0,
         "max_files_per_item must be a positive integer")
    for k in ("eligibility_evidence", "exclude_paths", "verification", "out_of_scope"):
        _req(isinstance(doc[k], list) and all(isinstance(x, str) and x for x in doc[k]), f"{k} must be a string list")
    for e in doc["eligibility_evidence"]:
        _req(e in EVIDENCE, f"unknown evidence type {e!r}")
    _req(isinstance(doc["policies"], list) and doc["policies"], "policies must be a non-empty list")
    seen = set()
    for e in doc["policies"]:
        _req(isinstance(e, dict) and _POLICY_KEYS <= set(e) <= _POLICY_KEYS | _POLICY_OPTIONAL,
             f"policy entry keys must be {sorted(_POLICY_KEYS)} plus optionally {sorted(_POLICY_OPTIONAL)}")
        _req(e.get("rollout", "cutover") in ROLLOUTS, f"rollout must be one of {list(ROLLOUTS)}, got {e.get('rollout')!r}")
        pol = policy_by_id(e["policy"])
        _req(pol is not None, f"unknown policy {e['policy']!r}")
        _req("rollout" not in e or e["policy"] in STAGED_POLICIES,
             f"{e['policy']}: only {sorted(STAGED_POLICIES)} may set a rollout strategy")
        _req(e["policy"] not in seen, f"duplicate policy {e['policy']!r}"); seen.add(e["policy"])
        _req(isinstance(e["languages"], list) and e["languages"], f"{e['policy']}: languages must be a non-empty list")
        _req(isinstance(e["patterns"], list) and e["patterns"], f"{e['policy']}: patterns must be a non-empty list")
        for lang in e["languages"]:
            _req(lang in pol.languages, f"{e['policy']}: policy does not support language {lang!r}")
        known = {p.id: p for p in pol.patterns}
        for pid in e["patterns"]:
            _req(pid in known, f"{e['policy']}: unknown pattern {pid!r}")
            _req(known[pid].language in e["languages"], f"{e['policy']}: pattern {pid} is for a language not in scope")


def load(path: str | None = None) -> Scope:
    path = path or DEFAULT_SCOPE
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, json.JSONDecodeError) as e:
        raise ScopeError(f"cannot load scope file {os.path.basename(path)}: {type(e).__name__}") from None
    validate(doc)
    return Scope(doc, hashlib.sha3_256(canonical_json(doc)).hexdigest(), path)


def render_markdown(scope: Scope | None = None) -> str:
    """docs/PILOT-SCOPE.md, generated from the scope file and the policy definitions it names.
    Regenerate with `python -m aegis.scope > docs/PILOT-SCOPE.md`; a test fails if the two drift."""
    from ..findings import EVIDENCE as EV
    from ..findings import FLAGS
    from ..remediate.workitems import ALLOWED_DEPS, policy_by_id, policy_sha3
    sc = scope or load()
    d = sc.document
    out = ["# Pilot scope: what Aegis will and will not migrate", "",
           f"<!-- Generated from aegis/scope/{os.path.basename(sc.path)} by `python -m aegis.scope`. Do not edit by hand. -->", "",
           f"**{d['title']}**  ", f"Scope `{sc.id}` version `{sc.version}`, scope hash (SHA3-256) `{sc.sha3}`.", "",
           d["summary"], "", "## Supported migrations and exact patterns", "",
           "| Policy (hash) | Language | Pattern | Matches (regex on the finding's code text) | Allowed new dependencies |",
           "|---|---|---|---|---|"]
    for e in d["policies"]:
        pol = policy_by_id(e["policy"])
        for pid in e["patterns"]:
            p = next(x for x in pol.patterns if x.id == pid)
            deps = ", ".join(f"`{x}`" for x in ALLOWED_DEPS.get(p.language, ()))
            out.append(f"| {pol.id} (`{policy_sha3(pol, p.language, sc.strategy(pol.id, p.language))[:16]}`) | {p.language} | `{p.id}`: {p.description} | "
                       f"`{p.match.replace('|', chr(92) + '|')}` | {deps} |")
    out += ["", "## Eligibility evidence", "",
            "A work item reaches a model only if it passes all of these. Otherwise the item is `HOLD` with the "
            "reason, and no model is called.", ""]
    for e in d["policies"]:
        pol = policy_by_id(e["policy"])
        out.append(f"- **{pol.id}**: every finding has rule `{', '.join(pol.accepted_rules)}`, a language in "
                   f"{', '.join(e['languages'])} and none of " + ", ".join(f"`{x}`" for x in pol.forbidden_flags)
                   + "; every non-companion finding has evidence " + ", ".join(f"`{x}`" for x in pol.required_evidence)
                   + "; at least one finding is an **anchor**: evidence "
                   + ", ".join(f"`{x}` ({EV[x]})" for x in pol.anchor_evidence)
                   + f", confidence at least {pol.min_confidence} (see docs/SCANNER-EVIDENCE.md)"
                   + " and matched code matching one of the patterns above.")
    out += ["- Companion findings (code with no matching pattern, or string literals flagged "
            + ", ".join(f"`{x}`" for x in sorted({f for e in d["policies"] for f in policy_by_id(e["policy"]).companion_flags}))
            + "): " + ("allowed; they are migrated with the anchor and recorded with role `companion`. A string "
                       "literal flagged `wire_identifier` is never a companion: the item is `HOLD` (precondition)."
                       if sc.companions else "**not allowed** in this scope; an item that has any is `HOLD`.")]
    out += ["- Scope-wide evidence: " + ", ".join(f"`{x}`" for x in d["eligibility_evidence"])
            + f". At most {d['max_files_per_item']} files per work item.",
            "- Never targeted (inventoried only): " + ", ".join(f"`{g}`" for g in d["exclude_paths"]) + ".",
            "- Findings flagged " + ", ".join(f"`{k}` ({v})" for k, v in FLAGS.items() if k in ("test", "comment", "already_hybrid"))
            + " are listed in the run record as unplanned, with the reason.",
            "- Each finding has a stable ID: SHA3-256 over (rule, path, enclosing symbol, normalised code text, "
            "ordinal). It survives line shifts and changes when the symbol or the code changes.",
            "- A patch may not change or remove any other code finding (same stable ID before and after), even in "
            "the same directory; such a patch is rejected and retried.",
            "- `--scope-override REASON` lets an out-of-scope item proceed (never a failed precondition). The reason "
            "is signed into the bundle, and the verifier rejects overridden bundles unless `--allow-scope-override`.",
            "", "## Verification steps", ""]
    out += [f"{i}. {s}" for i, s in enumerate(d["verification"], 1)]
    out += ["", "## Out of scope for this pilot", ""] + [f"- {s}" for s in d["out_of_scope"]]
    return "\n".join(out) + "\n"
