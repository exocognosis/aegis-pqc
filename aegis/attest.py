"""Attestation bundles.

Format v1.0:
- Merkle tree per RFC 6962 (leaf = H(0x00||d), node = H(0x01||l||r), split at
  the largest power of two below n), H = SHA3-256. No odd-node duplication.
- The signature covers the WHOLE bundle body, not just the Merkle root:
  message = b"AEGIS-BUNDLE-v1\\n" + hex(SHA3-256(canonical_json(body))),
  where body = the bundle without its "signature" field and canonical_json is
  UTF-8 JSON with sorted keys and compact separators. Changing any field
  (verdict, mutation gate, hashes, version) invalidates the signature.
- Verification requires a pinned signer fingerprint (SHA3-256 of the raw
  ML-DSA public key). A key embedded in the bundle is never trusted on its own.
"""
import datetime
import hashlib
import json

BUNDLE_VERSION = "1.0"
BUNDLE_VERSION_REMEDIATION = "1.1"  # adds subject + inference leaves
BUNDLE_VERSION_ELIGIBILITY = "1.2"  # 1.1 + eligibility (finding ids, policy id+hash, scope id/version/hash/override)
BUNDLE_VERSION_ROLLOUT = "1.3"  # 1.2 + signed rollout record
BUNDLE_VERSION_BASELINE = "1.4"  # 1.3 + signed list of tests that already failed before the patch (opt-in tolerance)
BUNDLE_VERSION_SYSTEM = "1.5"  # 1.3 + signed system-level gates (aegis/system_gates.py); baseline_failures optional
BASELINE_VERSIONS = (BUNDLE_VERSION_BASELINE, BUNDLE_VERSION_SYSTEM)  # formats that may carry baseline_failures
SIG_DOMAIN = b"AEGIS-BUNDLE-v1\n"


def _h(b):
    return hashlib.sha3_256(b).digest()


def canonical_json(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def merkle_root(leaves):
    """RFC 6962 Merkle tree hash over a list of str/bytes leaves; returns hex."""
    data = [l.encode() if isinstance(l, str) else l for l in leaves]

    def mth(items):
        if not items:
            return _h(b"")
        if len(items) == 1:
            return _h(b"\x00" + items[0])
        k = 1
        while k * 2 < len(items):
            k *= 2
        return _h(b"\x01" + mth(items[:k]) + mth(items[k:]))

    return mth(data).hex()


def leaves_for(inventory, plan, inference=()):
    """Evidence leaves in order: findings, plan steps, then (format 1.1) inference records."""
    return ([canonical_json(f) for f in inventory["findings"]] + [canonical_json(s) for s in plan["steps"]]
            + [canonical_json(i) for i in inference])


def signing_message(body):
    return SIG_DOMAIN + hashlib.sha3_256(canonical_json(body)).hexdigest().encode()


def fingerprint(public_key: bytes) -> str:
    return hashlib.sha3_256(public_key).hexdigest()


def unsigned_reason(e: BaseException) -> tuple[str, str]:
    """(status reason, operator hint) for a signing failure. The hint names the actual fix: a missing key, a
    missing PQC library and a KMS failure need different actions (qualification finding D)."""
    name = type(e).__name__
    if name == "KeyMissing" and "mldsa87" in str(e):
        return ("no ML-DSA-87 signing key, run `python -m aegis keygen cnsa-2.0`",
                "run `python -m aegis keygen cnsa-2.0`")
    if name == "KeyMissing":
        return "no signing key, run `python -m aegis keygen`", "run `python -m aegis keygen`"
    if isinstance(e, ImportError):
        mod = (getattr(e, "name", None) or "").split(".")[0]
        if mod == "pqcrypto":
            return "pqcrypto is not installed (`pip install pqcrypto`)", "install pqcrypto: `pip install pqcrypto`"
        if mod == "boto3":
            return "boto3 is not installed for AEGIS_SIGNER=kms (`pip install boto3`)", "install boto3 for KMS signing"
        return f"missing module {mod or 'unknown'}", f"install the missing module {mod or ''}".strip()
    import os
    if os.environ.get("AEGIS_SIGNER") == "kms":
        return f"KMS signing failed ({name})", f"KMS signing failed: {name}; check AEGIS_KMS_KEY_ID and AWS credentials"
    return f"signing failed ({name})", f"signing failed: {name}"


def baseline_failures(known) -> dict | None:
    """The signed format 1.4 field for tests tolerated as already failing, or None when there are none."""
    if not known:
        return None
    tests = sorted(known)
    return {"count": len(tests), "tests": tests, "sha3": hashlib.sha3_256(canonical_json(tests)).hexdigest()}


def baseline_failures_rejection(bundle, max_baseline_failures: int = 0) -> str | None:
    """The one relying-party decision on tolerated baseline failures, shared by every Aegis verifier path
    (`verify-bundle`, `verify-dsse`, MCP `aegis_verify`): None when accepted, else why not. A format 1.4 bundle is
    rejected unless its signed baseline_failures list is well formed and its count is at most
    max_baseline_failures (default 0: the relying party must opt in). A baseline_failures field is judged whatever
    the version string says, and is malformed under any version but 1.4 or 1.5. Bundles without one count as 0."""
    if type(max_baseline_failures) is not int or max_baseline_failures < 0:
        raise ValueError("max_baseline_failures must be a non-negative integer")
    if not isinstance(bundle, dict) or (bundle.get("bundle_version") != BUNDLE_VERSION_BASELINE
                                        and "baseline_failures" not in bundle):
        return None
    if bundle.get("bundle_version") not in BASELINE_VERSIONS:
        return (f"a baseline_failures field is malformed outside bundle format {BUNDLE_VERSION_BASELINE} or "
                f"{BUNDLE_VERSION_SYSTEM}")
    bf = bundle.get("baseline_failures")
    tests = bf.get("tests") if isinstance(bf, dict) else None
    count = bf.get("count") if isinstance(bf, dict) else None
    if not (isinstance(tests, list) and all(isinstance(t, str) for t in tests) and tests == sorted(set(tests))
            and type(count) is int and count == len(tests) > 0
            and bf.get("sha3") == hashlib.sha3_256(canonical_json(tests)).hexdigest()):
        return f"bundle format {bundle.get('bundle_version')} has a malformed baseline_failures field"
    if count > max_baseline_failures:
        return (f"bundle format {bundle.get('bundle_version')}: {count} test(s) already failed before the patch and were tolerated; accept "
                f"only with --max-baseline-failures {count} or more (max_baseline_failures={max_baseline_failures})")
    return None


def bundle(inventory, plan, mutation_result=None, inference=None, subject=None, eligibility=None, rollout=None,
           baseline_failures=None, system_gates=None, policy="nist-default", policy_parameters=None):
    """Build and sign a bundle. mutation_result=None means no migration ran
    (inventory-only scan): the verdict can never be SHIP in that case.
    eligibility (format 1.2): {"findings": [{id, rule, pattern}], "policy": {id, sha3},
    "scope": {id, version, sha3, override, override_reason}}.
    rollout (format 1.3): the signed rollout record (see aegis.remediate.rollout_record); non-None sets 1.3.
    baseline_failures (format 1.4, needs rollout): see baseline_failures(); non-empty sets 1.4. Only the sorted test
    ids are signed, never test output.
    system_gates (format 1.5, needs rollout): aegis.system_gates.build(...); sets 1.5. A SHIP then also needs every
    system gate passed or not_applicable; a failed gate HOLDs after a passing mutation gate.
    policy / policy_parameters: the compliance profile and the parameter sets measured in the migrated files
    (aegis/policy_profile.py). Additive signed fields in every format. Off the default profile a SHIP needs at least
    one parameter set and no violation, and the bundle is signed with the profile's algorithm."""
    from . import policy_profile
    policy_profile.check(policy)
    if baseline_failures and rollout is None:
        raise ValueError("baseline_failures (format 1.4) extends format 1.3: a rollout record is required")
    if system_gates is not None:
        from .system_gates import failed_names, system_gate_problems
        if rollout is None:
            raise ValueError("system_gates (format 1.5) extends format 1.3: a rollout record is required")
        bad = system_gate_problems(system_gates)
        if bad:
            raise ValueError("malformed system_gates: " + "; ".join(bad))
    from . import __version__
    v11 = inference is not None or subject is not None or eligibility is not None
    leaves = leaves_for(inventory, plan, inference or ())
    if mutation_result is None:
        verdict = "INVENTORY-ONLY - no migration executed, nothing to ship"
    elif mutation_result.get("passed") and system_gates is not None and failed_names(system_gates):
        verdict = "HOLD - system gate: " + ", ".join(failed_names(system_gates)) + " not passed"
    elif mutation_result.get("passed") and policy != policy_profile.DEFAULT and (
            not (policy_parameters or {}).get("used") or policy_parameters.get("violations")):
        bad = ", ".join((policy_parameters or {}).get("violations") or ()) or "no post-quantum parameter set found"
        verdict = f"HOLD - policy {policy}: {bad}"
    elif mutation_result.get("passed"):
        verdict = "SHIP"
    else:
        verdict = "HOLD - mutation gate not passed"
    targets = policy_profile.PROFILES[policy]["targets"]
    body = {
        "bundle_version": (BUNDLE_VERSION_SYSTEM if system_gates is not None else
                           BUNDLE_VERSION_BASELINE if baseline_failures else
                           BUNDLE_VERSION_ROLLOUT if rollout is not None else
                           BUNDLE_VERSION_ELIGIBILITY if eligibility is not None else
                           BUNDLE_VERSION_REMEDIATION if v11 else BUNDLE_VERSION),
        "tool": "aegis-pqc",
        "tool_version": __version__,
        "created_at_utc": datetime.datetime.now(datetime.UTC).isoformat(),
        "merkle_tree": "RFC6962-SHA3-256",
        "merkle_root": merkle_root(leaves),
        "leaf_count": len(leaves),
        "plan_hash": hashlib.sha3_256(canonical_json(plan)).hexdigest(),
        "inventory_hash": hashlib.sha3_256(canonical_json(inventory)).hexdigest(),
        "standards_coverage": {
            "FIPS 203": f"{targets['key_establishment']} key establishment",
            "FIPS 204": f"{targets['signature']} signatures + bundle signing",
            "FIPS 205": (f"{targets['long_lived']} long-lived anchors (see aegis reanchor)"
                         if policy == policy_profile.DEFAULT else
                         f"{targets['long_lived']} long-lived target (FIPS 205, not in the CNSA 2.0 suite)"),
        },
        "policy_profile": policy,
        "mutation_gate": mutation_result,
        "verdict": verdict,
    }
    if policy_parameters is not None:
        body["policy_parameters"] = policy_parameters
    if v11:
        # Informative records of every model call: integrity-protected, never used to derive the verdict.
        body["inference_leaf_count"] = len(inference or ())
        body["subject"] = subject
    if eligibility is not None:
        # What was eligible, under which policy definition and which pilot scope: all signed.
        body["eligibility"] = eligibility
    if rollout is not None:
        body["rollout"] = rollout
    if system_gates is not None:
        # Layer 5: the system-level gates the SHIP rests on, beside the mutation gate (aegis/system_gates.py).
        body["system_gates"] = system_gates
    if baseline_failures:
        # The relying party sees exactly which tests were already failing; verifiers reject 1.4 unless they opt in.
        body["baseline_failures"] = baseline_failures
    signer = policy_profile.PROFILES[policy]["signer"]
    try:
        from .signing import sign_message
        sig = sign_message(signing_message(body), algorithm=signer)
    except Exception as e:
        # Never embed local paths or error text in a shareable artifact: only a fixed reason and the exception type.
        reason, hint = unsigned_reason(e)
        sig = {"algorithm": f"{signer} (FIPS 204)", "status": f"UNSIGNED - {reason}"}
        if verdict == "SHIP":
            # No attestation, no ship: an unsigned bundle can never carry SHIP.
            body["verdict"] = f"HOLD - bundle unsigned ({hint})"
    return {**body, "signature": sig}
