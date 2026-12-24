"""Signed remediation run records (`remediation-run.json`).

A run record lists every work item and its verdict, HOLDs included. Bundles cover SHIPped items only, so before this
a HOLD was evidenced by an unsigned file. The record is now signed under its own domain, distinct from bundles: a
bundle signature never verifies as a run record and a run record never verifies as a bundle."""
from __future__ import annotations

import hashlib
import json

from .attest import canonical_json
from .policy_profile import PROFILES, check

RUN_DOMAIN = b"AEGIS-RUN-v1\n"
RUN_LABEL = "AEGIS-RUN-v1 || hex(SHA3-256(canonical_json(run record - signature)))"
KIND = "remediation-run"


def normalize(record: dict) -> dict:
    """The record exactly as it reads back from JSON (tuples become lists, keys become strings), so the digest a
    verifier recomputes from the file is the digest that was signed."""
    return json.loads(json.dumps(record))


def signing_message(body: dict) -> bytes:
    return RUN_DOMAIN + hashlib.sha3_256(canonical_json(body)).hexdigest().encode()


def record_sha3(record: dict) -> str:
    """SHA3-256 of the record without its signature: what escalations cite."""
    body = {k: v for k, v in normalize(record).items() if k != "signature"}
    return hashlib.sha3_256(canonical_json(body)).hexdigest()


def sign(record: dict) -> dict:
    """Return the normalized record with an embedded signature. Never raises and never changes a verdict: a run that
    cannot be signed still records what happened, marked UNSIGNED with a fixed reason (no paths, no error text)."""
    body = {k: v for k, v in normalize(record).items() if k != "signature"}
    signer = PROFILES[body.get("policy_profile", "nist-default")]["signer"]
    try:
        from .signing import sign_message
        sig = sign_message(signing_message(body), RUN_LABEL, signer)
    except Exception as e:
        from .attest import unsigned_reason
        reason, _hint = unsigned_reason(e)
        sig = {"algorithm": f"{signer} (FIPS 204)", "status": f"UNSIGNED - {reason}"}
    return {**body, "signature": sig}


def verify(record: dict, trusted=None) -> tuple[bool, str]:
    """(ok, message) for a run record read from disk. trusted: signer fingerprints (hex)."""
    from . import keystore
    from .signing import algorithm_of, fingerprint, trusted_from_env, verify_raw
    trusted = [t.lower() for t in (trusted if trusted is not None else trusted_from_env())]
    if not isinstance(record, dict) or record.get("kind") != KIND:
        return False, f"not a run record (kind must be {KIND!r})"
    s = record.get("signature") or {}
    if s.get("status") != "SIGNED":
        return False, "run record is unsigned"
    if s.get("signed_message") != RUN_LABEL:
        return False, "signature is not over the run-record domain"
    if not trusted:
        return False, "no trusted signer pinned (pass --trust <fingerprint> or set AEGIS_TRUSTED_KEYS)"
    try:
        pk = keystore.unb64(s["public_key_b64"])
        fp = fingerprint(pk)
        if fp not in trusted:
            return False, f"signer {fp[:16]}... is not a trusted key"
        body = {k: v for k, v in record.items() if k != "signature"}
        verify_raw(pk, signing_message(body), keystore.unb64(s["signature_b64"]))
    except Exception as e:
        return False, f"verification failed: {type(e).__name__}"
    return True, f"{algorithm_of(pk)} signature valid over full run record; signer {fp[:16]}... (pinned)"


def policy_rejection(record: dict, required: str) -> str | None:
    """Why a (signature-checked) run record was not made under `required`, or None. It checks the run: its profile, its
    signer and the parameter sets of each SHIPped item. A HOLD item shipped nothing, so it does not fail the run; the
    per-item evidence is each item's bundle."""
    from . import keystore
    from .signing import algorithm_of
    spec = PROFILES[check(required)]
    if record.get("policy_profile") != required:
        return f"run policy_profile is {record.get('policy_profile') or 'absent'}, not {required}"
    alg = algorithm_of(keystore.unb64(record["signature"]["public_key_b64"]))
    if alg not in spec["allowed"]:
        return f"run record is signed with {alg}, not allowed under {required}"
    for it in record.get("items", []):
        used = (it.get("policy_parameters") or {}).get("used") or []
        if it.get("verdict") == "SHIP" and (not used or any(u not in spec["allowed"] for u in used)):
            return f"item {it.get('id')} shipped parameter sets {used or 'unrecorded'}, not allowed under {required}"
    return None
