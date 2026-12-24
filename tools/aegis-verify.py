#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Aegis-PQC standalone verifier. Single file, no Aegis install required.
Requires only: pip install pqcrypto

Usage:
  python3 aegis-verify.py bundle <aegis-run.json | bundle.json> --trust <fp> [--trust <fp>...] [--any-verdict]
                                [--allow-scope-override] [--require-scope <scope sha3>] [--require-system-gates]
                                [--require-policy nist-default|cnsa-2.0]
  python3 aegis-verify.py anchor <anchor.json> <evidence-file> --trust <ml-fp> --trust <slh-fp>
          [--tsa-trust <sha256>...] [--anchored-not-after <ISO-8601>] [--require-tsa]
  python3 aegis-verify.py reanchor-artifact <record.json> <artifact> --trust <ml-fp> --trust <slh-fp>
          --classical-trust <ed25519-fp> [--tsa-trust <sha256>...] [--anchored-not-after <ISO-8601>]
          [--require-tsa]

Trusted signer fingerprints (SHA3-256 of the raw public key, hex) come from
--trust or AEGIS_TRUSTED_KEYS (comma separated). Without a pinned key nothing
verifies: a key embedded in the record proves nothing about who signed it.

Bundle checks: ML-DSA-65 signature over the full canonical bundle body (any
edited field fails), signer pinned, and when the run record carries them,
inventory hash, plan hash and RFC 6962 Merkle root recomputed (format 1.1:
including the inference records). Inference records never affect the verdict. Format 1.2 adds
eligibility: finding ids must exist in the inventory with the same rule, policy and scope hashes are
recomputed from the run record's policy_definition and scope_document, and a bundle whose scope was
overridden fails unless --allow-scope-override. By default the verdict must also be SHIP;
--any-verdict checks authenticity only. Unknown bundle versions fail. --require-scope <sha3> (pilot
verification) additionally requires a 1.2 bundle signed under exactly that pilot scope.

Artifact re-anchor (anchor format 3) additionally needs `cryptography` for the
Ed25519 check, and a SEPARATE classical pin set (--classical-trust or
AEGIS_CLASSICAL_TRUSTED_KEYS); --trust never satisfies a classical pin.
RFC 3161 (anchor formats 2 and 3): a record with an `rfc3161` token is checked
with `cryptography` (CMS signature over the signed attributes, messageDigest of
TSTInfo, imprint = SHA-256 of the recomputed payload, nonce, ESS signing
certificate) and the TSA signing certificate must be pinned: --tsa-trust <hex
SHA-256 of the certificate DER> or AEGIS_TSA_TRUSTED_CERTS. A token that is
present but unpinned or invalid fails. --anchored-not-after then uses the TSA
genTime instead of the signer's clock. A record without a token is unchanged,
unless --require-tsa is given: then a missing or untrusted token fails
(rfc3161_required). --anchored-not-after with a pinned TSA implies --require-tsa,
because the token is unsigned and could be stripped to fall back to the signer's clock.
Relying-party policy (bundles; checked over signed fields, all optional): --min-mutation-score F
(killed / (total - equivalent), 0..1), --max-equivalent N, --min-mutants N (judged mutants),
--base-commit SHA (subject.base.git_commit prefix, at least 7 hex chars). A bundle without a mutation
gate fails any mutation policy. --require-rollout staged|cutover|any (format 1.3 signed rollout.strategy;
"any" needs rollout.strategy staged or cutover; a bundle older than 1.3 fails only this check).
--max-baseline-failures N (default 0): a format 1.4 bundle signs the tests that already failed before the patch
and were tolerated; it fails policy_baseline_failures when that count exceeds N, so a 1.4 bundle verifies only
when the relying party opts in. A bundle older than 1.4 counts as 0.
Format 1.5 (system-level gates, always checked): the signed system_gates field must be present and
self-consistent (taint_sinks_clean, state_equivalence_fuzz_runs, transport_boundary_check), and a SHIP needs
every gate passed or not_applicable; a run record must also carry system_gates_evidence whose hash matches.
--require-system-gates rejects bundles older than 1.5 and not_applicable gates (policy_system_gates).
--require-policy nist-default|cnsa-2.0: the signed policy_profile must be that profile, every signed
policy_parameters.used parameter set and the signer's own key must be allowed by this file's table (cnsa-2.0:
ML-KEM-1024, ML-DSA-87, SLH-DSA-SHA2-256s/f), and a run record's policy_definition must carry its security level. A
bundle without these fields fails. It checks parameter sets, not CNSA 2.0 compliance of a system: SLH-DSA is not in the
CNSA 2.0 suite, and hybrid output (policy_parameters.hybrid) keeps a classical half.
Bundles are signed with ML-DSA-65, or ML-DSA-87 under cnsa-2.0; the pinned public key's length decides which.
Exit code 0 = verified, 1 = failed, 2 = usage."""
import base64
import datetime
import hashlib
import json
import os
import sys

SIG_DOMAIN = b"AEGIS-BUNDLE-v1\n"
KNOWN_VERSIONS = ("1.0", "1.1", "1.2", "1.3", "1.4", "1.5")
# --require-policy: the parameter sets each profile accepts (same table as aegis/policy_profile.py; a test keeps them
# equal) and the security level a run record's policy_definition must carry.
_SLH_ALL = tuple(f"SLH-DSA-{h}-{n}{v}" for h in ("SHA2", "SHAKE") for n in (128, 192, 256) for v in "sf")
POLICY_PROFILES = {
    "nist-default": {"allowed": ("ML-KEM-768", "ML-KEM-1024", "ML-DSA-65", "ML-DSA-87") + _SLH_ALL,
                     "levels": ("L3", "L5")},
    "cnsa-2.0": {"allowed": ("ML-KEM-1024", "ML-DSA-87", "SLH-DSA-SHA2-256s", "SLH-DSA-SHA2-256f"), "levels": ("L5",)},
}
SIGNER_BY_PK_LEN = {1952: "ML-DSA-65", 2592: "ML-DSA-87"}  # FIPS 204 public key sizes


def signer_algorithm(b):
    """The signer's algorithm from the embedded public key's length. The key is pinned by fingerprint; the
    signature's own `algorithm` text is unsigned and never used. None when the key is unusable."""
    try:
        return SIGNER_BY_PK_LEN.get(len(base64.b64decode(_obj(b.get("signature"))["public_key_b64"])))
    except (KeyError, TypeError, ValueError):
        return None


def _since(version, first):
    """True when a known bundle version is `first` or later (each format extends the previous one)."""
    return version in KNOWN_VERSIONS and KNOWN_VERSIONS.index(version) >= KNOWN_VERSIONS.index(first)


def _h(b): return hashlib.sha3_256(b).digest()
def canonical_json(o): return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
def fp(pk): return hashlib.sha3_256(pk).hexdigest()


def merkle_root(leaves):
    def mth(items):
        if not items: return _h(b"")
        if len(items) == 1: return _h(b"\x00" + items[0])
        k = 1
        while k * 2 < len(items): k *= 2
        return _h(b"\x01" + mth(items[:k]) + mth(items[k:]))
    return mth(leaves).hex()


def _sha3_json(o): return hashlib.sha3_256(canonical_json(o)).hexdigest()


def _obj(x):
    """A record field that must be a JSON object: anything else reads as empty (and fails the checks that need it)."""
    return x if isinstance(x, dict) else {}


def _objs(x):
    """A record field that must be a list of JSON objects: non-lists read as empty, non-object items are dropped."""
    return [i for i in x if isinstance(i, dict)] if isinstance(x, list) else []


def _check_eligibility(run, b, checks):
    el = b.get("eligibility")
    if not isinstance(el, dict):
        checks["eligibility_present"] = False
        return False
    pol, scope = _obj(el.get("policy")), _obj(el.get("scope"))
    checks["eligibility_policy_matches_subject"] = pol.get("id") == _obj(b.get("subject")).get("policy")
    raw = el.get("findings")
    items = _objs(raw)
    ids = [x.get("id") for x in items]
    checks["eligibility_has_findings"] = (bool(ids) and isinstance(raw, list) and len(items) == len(raw)
                                          and len(set(map(repr, ids))) == len(ids))
    inv = run.get("inventory")
    if inv is not None:
        rules = {f.get("id"): f.get("rule") for f in _objs(_obj(inv).get("findings"))}
        checks["eligibility_findings_in_inventory"] = all(
            x.get("id") in rules and rules[x.get("id")] == x.get("rule") for x in items)
    if run.get("policy_definition") is not None:
        d = _obj(run["policy_definition"])
        checks["policy_hash_matches"] = (_sha3_json(d) == pol.get("sha3") and d.get("id") == pol.get("id")
                                         and d.get("language") == pol.get("language"))
    if run.get("scope_document") is not None:
        d = _obj(run["scope_document"])
        checks["scope_hash_matches"] = (_sha3_json(d) == scope.get("sha3") and d.get("scope") == scope.get("id")
                                        and d.get("version") == scope.get("version"))
    return bool(scope.get("override"))


def mutation_score(gate):
    """killed / (total - equivalent) from the signed mutation_gate, or None when the bundle has no usable gate."""
    if not isinstance(gate, dict):
        return None
    try:
        killed, total = int(gate["killed"]), int(gate["total_mutants"])
        eq = len(gate.get("equivalent_mutants") or [])
    except (KeyError, TypeError, ValueError):
        return None
    judged = total - eq
    return (killed / judged) if judged > 0 and 0 <= killed <= judged else None


def _baseline_failures_ok(b):
    """Format 1.4 (and 1.5): the signed list of tests that already failed before the patch is well formed and
    self-consistent. The field is malformed under any other version."""
    bf = b.get("baseline_failures")
    if b.get("bundle_version") not in ("1.4", "1.5") or not isinstance(bf, dict):
        return False
    tests, count = bf.get("tests"), bf.get("count")
    return (isinstance(tests, list) and all(isinstance(t, str) for t in tests) and tests == sorted(set(tests))
            and type(count) is int and count == len(tests) > 0 and bf.get("sha3") == _sha3_json(tests))


def _require_policy(b, want, run, checks):
    """--require-policy: the signed label, and then what the label claims, judged against this file's own table. A
    validly signed bundle that says cnsa-2.0 but records ML-DSA-65, or that ML-DSA-65 signed, fails."""
    spec = POLICY_PROFILES[want]
    checks["policy_profile"] = b.get("policy_profile") == want
    used = _obj(b.get("policy_parameters")).get("used")
    checks["policy_parameter_sets"] = (isinstance(used, list) and bool(used)
                                       and all(isinstance(u, str) and u in spec["allowed"] for u in used))
    checks["policy_signer_algorithm"] = signer_algorithm(b) in spec["allowed"]
    if run.get("policy_definition") is not None:  # its hash is checked against the signed eligibility record
        checks["policy_security_level"] = _obj(run["policy_definition"]).get("security_level", "L3") in spec["levels"]


def _policy(b, policy, checks, run=None):
    """Relying-party policy over signed fields (only meaningful once the signature checks pass)."""
    gate = b.get("mutation_gate")
    if policy.get("min_mutation_score") is not None:
        score = mutation_score(gate)
        checks["policy_mutation_score"] = score is not None and score >= policy["min_mutation_score"]
    if policy.get("max_equivalent") is not None:
        eq = len((gate or {}).get("equivalent_mutants") or []) if isinstance(gate, dict) else None
        checks["policy_max_equivalent"] = eq is not None and eq <= policy["max_equivalent"]
    if policy.get("min_mutants") is not None:
        try:
            n = int((gate or {}).get("total_mutants", -1)) - len((gate or {}).get("equivalent_mutants") or [])
        except (TypeError, ValueError, AttributeError):
            n = -1
        checks["policy_min_mutants"] = n >= policy["min_mutants"]
    if policy.get("base_commit"):
        got = str(_obj(_obj(b.get("subject")).get("base")).get("git_commit") or "").lower()
        want = policy["base_commit"].lower()
        checks["policy_base_commit"] = len(want) >= 7 and got.startswith(want)
    if policy.get("require_rollout"):
        want, ro = policy["require_rollout"], b.get("rollout")
        ver = b.get("bundle_version")
        has = _since(ver, "1.3") and isinstance(ro, dict)
        checks["policy_rollout"] = has and ro.get("strategy") in (("staged", "cutover") if want == "any" else (want,))
    # Always evaluated for a 1.4 bundle, and for a baseline_failures field under any version (default 0: a relying
    # party must opt in to tolerated failures); a bundle without either counts as 0 tolerated failures.
    present = b.get("bundle_version") == "1.4" or "baseline_failures" in b
    if present or policy.get("max_baseline_failures") is not None:
        cap = policy.get("max_baseline_failures") or 0
        if present:
            checks["policy_baseline_failures"] = _baseline_failures_ok(b) and b["baseline_failures"]["count"] <= cap
        else:
            checks["policy_baseline_failures"] = True
    if policy.get("require_policy"):
        _require_policy(b, policy["require_policy"], run or {}, checks)
    if policy.get("require_system_gates"):
        checks["policy_system_gates"] = system_gates_rejection(b, require=True) is None
    return all(v is True for k, v in checks.items() if k.startswith("policy_"))


def verify_bundle(data, trusted, any_verdict=False, allow_scope_override=False, require_scope=None, policy=None):
    if not isinstance(data, dict):
        return False, {"record_is_object": False}
    run = data if "bundle" in data else {"bundle": data}
    b = run["bundle"]
    if not isinstance(b, dict):
        return False, {"bundle_is_object": False}
    checks = {}
    version = b.get("bundle_version")
    checks["known_bundle_version"] = version in KNOWN_VERSIONS
    sig = _obj(b.get("signature"))
    checks["signed"] = sig.get("status") == "SIGNED"
    alg = signer_algorithm(b) or "ML-DSA-65"
    sig_check = alg.lower().replace("-", "_") + "_signature_over_bundle"
    try:
        pk = base64.b64decode(sig["public_key_b64"])
        checks["signer_pinned"] = fp(pk) in trusted
        from pqcrypto.sign import ml_dsa_65, ml_dsa_87
        ml = ml_dsa_87 if alg == "ML-DSA-87" else ml_dsa_65
        body = {k: v for k, v in b.items() if k != "signature"}
        msg = SIG_DOMAIN + hashlib.sha3_256(canonical_json(body)).hexdigest().encode()
        ml.verify(pk, msg, base64.b64decode(sig["signature_b64"]))
        checks[sig_check] = True
    except Exception:
        checks.setdefault("signer_pinned", False)
        checks[sig_check] = False
    inv, pl = run.get("inventory"), run.get("plan")
    if inv is not None:
        checks["inventory_hash_matches"] = hashlib.sha3_256(canonical_json(inv)).hexdigest() == b.get("inventory_hash")
    if pl is not None:
        checks["plan_hash_matches"] = hashlib.sha3_256(canonical_json(pl)).hexdigest() == b.get("plan_hash")
    if inv is not None and pl is not None:
        fs, st = _obj(inv).get("findings"), _obj(pl).get("steps")
        fs, st = (fs if isinstance(fs, list) else []), (st if isinstance(st, list) else [])
        leaves = [canonical_json(f) for f in fs] + [canonical_json(x) for x in st]
        if _since(version, "1.1"):
            inf = run.get("inference", [])
            inf = inf if isinstance(inf, list) else []
            checks["inference_leaf_count_matches"] = len(inf) == b.get("inference_leaf_count")
            leaves += [canonical_json(i) for i in inf]
        checks["merkle_root_recomputed_matches"] = merkle_root(leaves) == b.get("merkle_root")
    overridden = _check_eligibility(run, b, checks) if _since(version, "1.2") else False
    if version == "1.4" or "baseline_failures" in b:
        checks["baseline_failures_well_formed"] = _baseline_failures_ok(b)
    if version == SYSTEM_GATES_VERSION or "system_gates" in b:
        # Layer 5: present, sound and self-consistent, and a SHIP only over passed (or not_applicable) gates.
        checks["system_gates_present"] = version == SYSTEM_GATES_VERSION and isinstance(b.get("system_gates"), dict)
        checks["system_gates_consistent"] = not system_gate_problems(b.get("system_gates"))
        checks["system_gates_support_verdict"] = system_gates_rejection(b) is None
        if run is data:
            # A run record (not a bare bundle) must carry the evidence the bundle hashes.
            checks["system_gates_evidence_matches"] = not system_gates_evidence_problems(
                b, run.get("system_gates_evidence"))
    authentic = all(v is True for v in checks.values())
    checks["verdict"] = b.get("verdict")
    if require_scope:
        checks["required_scope_matches"] = (_since(version, "1.2") and str(
            _obj(_obj(b.get("eligibility")).get("scope")).get("sha3", "")).lower() == require_scope.lower())
    authentic = authentic and checks.get("required_scope_matches", True)
    if _since(version, "1.2"):
        checks["scope_override"] = overridden
    policy_ok = _policy(b, policy or {}, checks, run)
    ok = authentic and policy_ok and (any_verdict or str(b.get("verdict", "")).startswith("SHIP")) \
        and (allow_scope_override or not overridden)
    return ok, checks


# ---- BEGIN SHARED SYSTEM GATES (verbatim copy in tools/aegis-verify.py; tests enforce parity) ----
SYSTEM_GATES_VERSION = "1.5"
SYSTEM_GATES_SCHEMA = "aegis/system-gates/v1"
SYSTEM_GATE_NAMES = ("state_equivalence_fuzz_runs", "taint_sinks_clean", "transport_boundary_check")
SYSTEM_GATE_STATUSES = ("passed", "failed", "not_applicable")
TAINT_SINK_KINDS = ("equality", "hash", "map_key", "size")
ENTROPY_REGIMES = ("seeded", "unseeded")


def system_gates_sha3(obj):
    """SHA3-256 hex of canonical JSON (sorted keys, compact, UTF-8): the hash every gate evidence field signs."""
    data = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return hashlib.sha3_256(data).hexdigest()


def _sg_int(x):
    return type(x) is int and x >= 0


def _sg_hex64(x):
    return isinstance(x, str) and len(x) == 64 and all(c in "0123456789abcdef" for c in x)


def _sg_reason(g):
    return isinstance(g.get("reason"), str) and g["reason"].strip() != ""


def system_gate_problems(sg):
    """Why a signed system_gates field is malformed or self-inconsistent ([] when it is sound). Never raises."""
    if not isinstance(sg, dict):
        return ["system_gates is not an object"]
    out = []
    if sg.get("schema") != SYSTEM_GATES_SCHEMA:
        out.append("system_gates.schema is not " + SYSTEM_GATES_SCHEMA)
    gates = sg.get("gates")
    if not isinstance(gates, dict):
        return out + ["system_gates.gates is not an object"]
    if sorted(gates) != list(SYSTEM_GATE_NAMES):
        out.append("system_gates.gates must hold exactly " + ", ".join(SYSTEM_GATE_NAMES))
    for name in SYSTEM_GATE_NAMES:
        g = gates.get(name)
        if not isinstance(g, dict) or g.get("status") not in SYSTEM_GATE_STATUSES:
            out.append(f"{name}: missing, or status not one of {', '.join(SYSTEM_GATE_STATUSES)}")
            continue
        st = g["status"]
        if st == "not_applicable":
            if not _sg_reason(g):
                out.append(f"{name}: not_applicable needs a reason")
            continue
        if name == "taint_sinks_clean":
            counts = g.get("counts")
            ok = (isinstance(counts, dict) and sorted(counts) == list(TAINT_SINK_KINDS)
                  and all(_sg_int(v) for v in counts.values()) and _sg_int(g.get("unresolved"))
                  and _sg_int(g.get("files_scanned")) and _sg_int(g.get("files_unparsed"))
                  and _sg_hex64(g.get("findings_sha3")))
            if not ok:
                out.append(f"{name}: malformed fields")
            elif g["unresolved"] != sum(counts.values()):
                out.append(f"{name}: unresolved != sum(counts)")
            elif (st == "passed") != (g["unresolved"] == 0 and g["files_unparsed"] == 0):
                out.append(f"{name}: status {st} contradicts unresolved={g['unresolved']}, "
                           f"files_unparsed={g['files_unparsed']}")
        elif name == "state_equivalence_fuzz_runs":
            runs = g.get("runs")
            ok = isinstance(runs, list) and all(
                isinstance(r, dict) and r.get("regime") in ENTROPY_REGIMES and type(r.get("passed")) is bool
                and type(r.get("returncode")) is int
                and ((r["regime"] == "seeded" and _sg_int(r.get("seed"))) or
                     (r["regime"] == "unseeded" and "seed" not in r))
                for r in runs) and _sg_int(g.get("total_runs")) and _sg_int(g.get("passed_runs"))
            if not ok:
                out.append(f"{name}: malformed fields")
                continue
            passed = sum(1 for r in runs if r["passed"])
            regimes = {r["regime"] for r in runs}
            if g["total_runs"] != len(runs) or g["passed_runs"] != passed:
                out.append(f"{name}: total_runs/passed_runs do not match the runs")
            elif (st == "passed") != (passed == len(runs) and regimes == set(ENTROPY_REGIMES)):
                out.append(f"{name}: status {st} contradicts the runs (both regimes, every run passing)")
        else:
            caps, objs = g.get("caps"), g.get("objects")
            ok = (isinstance(caps, dict) and caps != {} and all(isinstance(k, str) and _sg_int(v) and v > 0
                                                               for k, v in caps.items())
                  and _sg_hex64(g.get("caps_sha3")) and isinstance(objs, list)
                  and all(isinstance(o, dict) and isinstance(o.get("sink"), str) and _sg_int(o.get("needed"))
                          and _sg_int(o.get("cap")) for o in objs)
                  and _sg_int(g.get("objects_checked")) and _sg_int(g.get("violations")))
            if not ok:
                out.append(f"{name}: malformed fields")
                continue
            over = sum(1 for o in objs if o["needed"] > o["cap"])
            if g["caps_sha3"] != system_gates_sha3(caps):
                out.append(f"{name}: caps_sha3 does not match caps")
            elif g["objects_checked"] != len(objs) or g["violations"] != over:
                out.append(f"{name}: objects_checked/violations do not match the objects")
            elif (st == "passed") != (over == 0):
                out.append(f"{name}: status {st} contradicts {over} oversized object(s)")
    return out


def system_gates_passed(sg, require=False):
    """Every gate passed (not_applicable counts only when require is False). False for a malformed field."""
    if system_gate_problems(sg):
        return False
    ok = ("passed",) if require else ("passed", "not_applicable")
    return all(sg["gates"][n]["status"] in ok for n in SYSTEM_GATE_NAMES)


def system_gates_rejection(bundle, require=False):
    """The one relying-party decision on system gates, shared by every verifier path: None when accepted, else why.
    A format 1.5 bundle must carry a sound system_gates field, and a 1.5 SHIP needs every gate passed (or
    not_applicable, unless require). A system_gates field under any other version is malformed. With require (the
    relying party needs system-level evidence) a bundle older than 1.5, or a not_applicable gate, is rejected."""
    if not isinstance(bundle, dict):
        return "bundle is not an object"
    v15 = bundle.get("bundle_version") == SYSTEM_GATES_VERSION
    if not v15 and "system_gates" not in bundle:
        return ("bundle format %s has no system gates (needs %s)" % (bundle.get("bundle_version"),
                                                                     SYSTEM_GATES_VERSION)) if require else None
    if not v15:
        return "a system_gates field is malformed outside bundle format " + SYSTEM_GATES_VERSION
    if "system_gates" not in bundle:
        return "bundle format 1.5 omits its system_gates field"
    bad = system_gate_problems(bundle["system_gates"])
    if bad:
        return "bundle format 1.5 has malformed system gates: " + "; ".join(bad)
    gates = bundle["system_gates"]["gates"]
    failed = [n for n in SYSTEM_GATE_NAMES if gates[n]["status"] == "failed"]
    if str(bundle.get("verdict", "")).startswith("SHIP") and failed:
        return "SHIP verdict with failing system gate(s): " + ", ".join(failed)
    if require:
        na = [n for n in SYSTEM_GATE_NAMES if gates[n]["status"] == "not_applicable"]
        if na:
            return "system gate(s) not applicable, but required: " + ", ".join(na)
    return None


def system_gates_evidence_problems(bundle, evidence):
    """Run-record check for a 1.5 bundle: the unsigned evidence lists hash to what the bundle signs. [] when sound."""
    sg = bundle.get("system_gates") if isinstance(bundle, dict) else None
    if not isinstance(sg, dict) or not isinstance(sg.get("gates"), dict):
        return ["no system gates to check evidence against"]
    if not isinstance(evidence, dict):
        return ["run record omits system_gates_evidence"]
    out = []
    g = sg["gates"].get("taint_sinks_clean")
    if isinstance(g, dict) and g.get("status") != "not_applicable":
        ev = evidence.get("taint_sinks_clean")
        if not isinstance(ev, list):
            out.append("taint_sinks_clean evidence missing")
        elif system_gates_sha3(ev) != g.get("findings_sha3"):
            out.append("taint_sinks_clean evidence does not match findings_sha3")
        elif len(ev) != g.get("unresolved"):
            out.append("taint_sinks_clean evidence count does not match unresolved")
    return out
# ---- END SHARED SYSTEM GATES ----


# ---- BEGIN SHARED RFC3161 (verbatim copy in tools/aegis-verify.py; tests enforce parity) ----
RFC3161_OID_SIGNED_DATA = "1.2.840.113549.1.7.2"
RFC3161_OID_TSTINFO = "1.2.840.113549.1.9.16.1.4"
RFC3161_OID_CONTENT_TYPE = "1.2.840.113549.1.9.3"
RFC3161_OID_MESSAGE_DIGEST = "1.2.840.113549.1.9.4"
RFC3161_OID_SIGNING_CERT = "1.2.840.113549.1.9.16.2.12"
RFC3161_OID_SIGNING_CERT_V2 = "1.2.840.113549.1.9.16.2.47"
RFC3161_OID_EKU_TIMESTAMPING = "1.3.6.1.5.5.7.3.8"
RFC3161_HASHES = {"2.16.840.1.101.3.4.2.1": "sha256", "2.16.840.1.101.3.4.2.2": "sha384",
                  "2.16.840.1.101.3.4.2.3": "sha512"}
RFC3161_RSA = "1.2.840.113549.1.1.1"
RFC3161_RSA_PSS = "1.2.840.113549.1.1.10"
RFC3161_MGF1 = "1.2.840.113549.1.1.8"
RFC3161_RSA_SIGS = {"1.2.840.113549.1.1.11": "sha256", "1.2.840.113549.1.1.12": "sha384",
                    "1.2.840.113549.1.1.13": "sha512"}
RFC3161_ECDSA_SIGS = {"1.2.840.10045.4.3.2": "sha256", "1.2.840.10045.4.3.3": "sha384",
                      "1.2.840.10045.4.3.4": "sha512"}
RFC3161_INFO_KEYS = ("rfc3161_gen_time", "rfc3161_gen_time_latest", "rfc3161_tsa_cert_sha256", "rfc3161_error", "anchored_not_after_time_source")
RFC3161_MAX_TOKEN = 1 << 20


class DERError(ValueError):
    """Malformed or non-DER input."""


def der_read(buf, off):
    """One TLV at buf[off:] -> (tag, value_start, value_end). Strict DER: low tag numbers, definite minimal lengths."""
    if off + 2 > len(buf):
        raise DERError("truncated header")
    tag, n, p = buf[off], buf[off + 1], off + 2
    if tag & 0x1F == 0x1F:
        raise DERError("high tag numbers are not supported")
    if n & 0x80:
        k = n & 0x7F
        if k == 0 or k > 4:
            raise DERError("indefinite or oversized length")
        if p + k > len(buf):
            raise DERError("truncated length")
        if buf[p] == 0:
            raise DERError("non-minimal length")
        n = int.from_bytes(buf[p:p + k], "big")
        p += k
        if n < 0x80:
            raise DERError("non-minimal length")
    if p + n > len(buf):
        raise DERError("truncated value")
    return tag, p, p + n


def der_parse(buf):
    """Exactly one TLV, no trailing bytes -> (tag, value, raw)."""
    buf = bytes(buf)
    tag, s, e = der_read(buf, 0)
    if e != len(buf):
        raise DERError("trailing bytes")
    return tag, buf[s:e], buf


def der_children(value):
    out, off = [], 0
    while off < len(value):
        tag, s, e = der_read(value, off)
        out.append((tag, value[s:e], value[off:e]))
        off = e
    return out


def der_seq(node, tag=0x30):
    if node[0] != tag:
        raise DERError(f"expected tag 0x{tag:02x}, got 0x{node[0]:02x}")
    return der_children(node[1])


def der_prim(node, tag, what):
    if node[0] != tag:
        raise DERError(f"expected {what}")
    return node[1]


def der_int(node):
    v = der_prim(node, 0x02, "INTEGER")
    if not v or (len(v) > 1 and ((v[0] == 0 and v[1] < 0x80) or (v[0] == 0xFF and v[1] >= 0x80))):
        raise DERError("non-minimal INTEGER")
    return int.from_bytes(v, "big", signed=True)


def der_bool(node):
    v = der_prim(node, 0x01, "BOOLEAN")
    if v not in (b"\x00", b"\xff"):
        raise DERError("non-DER BOOLEAN")
    return v == b"\xff"


def der_oid(node):
    v = der_prim(node, 0x06, "OBJECT IDENTIFIER")
    if not v or v[-1] & 0x80:
        raise DERError("bad OID")
    arcs, cur, start = [], 0, True
    for b in v:
        if start and b == 0x80:
            raise DERError("non-minimal OID arc")
        cur, start = (cur << 7) | (b & 0x7F), not (b & 0x80)
        if start:
            arcs.append(cur)
            cur = 0
    first = min(arcs[0] // 40, 2)
    return ".".join(str(a) for a in [first, arcs[0] - 40 * first] + arcs[1:])


def der_algid(node, allow_params=False):
    """AlgorithmIdentifier -> (oid, params node or None). Hash identifiers allow only absent or NULL params."""
    kids = der_seq(node)
    if not 1 <= len(kids) <= 2:
        raise DERError("bad AlgorithmIdentifier")
    params = kids[1] if len(kids) == 2 else None
    if params is not None and not allow_params and params[2] != b"\x05\x00":
        raise DERError("unexpected algorithm parameters")
    return der_oid(kids[0]), params


def der_hash(node):
    oid, _ = der_algid(node)
    if oid not in RFC3161_HASHES:
        raise DERError(f"unsupported hash algorithm {oid}")
    return RFC3161_HASHES[oid]


def der_gentime(node):
    """GeneralizedTime in DER form YYYYMMDDHHMMSS[.f]Z -> aware UTC datetime."""
    s = der_prim(node, 0x18, "GeneralizedTime").decode("ascii")
    if len(s) < 15 or s[-1] != "Z" or not s[:14].isdigit():
        raise DERError("genTime must be YYYYMMDDHHMMSS[.f]Z")
    frac = s[14:-1]
    micro = 0
    if frac:
        if frac[0] != "." or len(frac) < 2 or not frac[1:].isdigit() or frac[-1] == "0":
            raise DERError("bad genTime fraction")
        micro = int(frac[1:7].ljust(6, "0"))
    return datetime.datetime(int(s[0:4]), int(s[4:6]), int(s[6:8]), int(s[8:10]), int(s[10:12]), int(s[12:14]),
                             micro, tzinfo=datetime.timezone.utc)


def der_tbs_issuer_serial(cert_der):
    """(issuer Name raw DER, serial) from a certificate's TBSCertificate."""
    tbs = der_seq(der_seq(der_parse(cert_der))[0])
    i = 1 if tbs and tbs[0][0] == 0xA0 else 0
    return tbs[i + 2][2], der_int(tbs[i])


def rfc3161_parse_accuracy(node):
    """Accuracy ::= SEQUENCE {seconds INTEGER OPTIONAL, millis [0] 1..999 OPTIONAL, micros [1] 1..999 OPTIONAL}."""
    secs, millis, micros, last = 0, 0, 0, -1
    for tag, val, raw in der_seq(node):
        rank = {0x02: 0, 0x80: 1, 0x81: 2}.get(tag)
        if rank is None or rank <= last:
            raise DERError("bad Accuracy")
        last = rank
        n = der_int((0x02, val, raw))
        if rank == 0:
            if n < 0:
                raise DERError("negative accuracy")
            secs = n
        elif not 1 <= n <= 999:
            raise DERError("accuracy millis/micros out of range")
        elif rank == 1:
            millis = n
        else:
            micros = n
    return datetime.timedelta(seconds=secs, milliseconds=millis, microseconds=micros)


def rfc3161_parse_tstinfo(econtent):
    t = der_seq(der_parse(econtent))
    if len(t) < 5:
        raise DERError("TSTInfo too short")
    if der_int(t[0]) != 1:
        raise DERError("TSTInfo version is not 1")
    der_oid(t[1])
    mi = der_seq(t[2])
    if len(mi) != 2:
        raise DERError("bad MessageImprint")
    info = {"imprint_alg": der_hash(mi[0]), "imprint": der_prim(mi[1], 0x04, "OCTET STRING"),
            "serial": der_int(t[3]), "gen_time": der_gentime(t[4]), "nonce": None,
            "accuracy": datetime.timedelta(0)}
    rest, order = t[5:], [0x30, 0x01, 0x02, 0xA0, 0xA1]   # accuracy, ordering, nonce, tsa, extensions
    pos = 0
    for node in rest:
        while pos < len(order) and order[pos] != node[0]:
            pos += 1
        if pos == len(order):
            raise DERError("unexpected or out-of-order TSTInfo field")
        if node[0] == 0x30:
            info["accuracy"] = rfc3161_parse_accuracy(node)
        elif node[0] == 0x01:
            der_bool(node)
        elif node[0] == 0x02:
            info["nonce"] = der_int(node)
        elif node[0] == 0xA1:
            for ext in der_children(node[1]):
                e = der_seq(ext)
                der_oid(e[0])
                if len(e) == 3 and der_bool(e[1]):
                    raise DERError("unknown critical TSTInfo extension")
                if len(e) not in (2, 3) or e[-1][0] != 0x04:
                    raise DERError("bad TSTInfo extension")
        pos += 1
    return info


def rfc3161_parse_token(der):
    """TimeStampToken (CMS ContentInfo / SignedData / TSTInfo) -> dict. Raises DERError on anything unexpected."""
    if not isinstance(der, (bytes, bytearray)) or len(der) > RFC3161_MAX_TOKEN:
        raise DERError("token must be at most 1 MiB of bytes")
    ci = der_seq(der_parse(der))
    if len(ci) != 2 or der_oid(ci[0]) != RFC3161_OID_SIGNED_DATA:
        raise DERError("content type is not signedData")
    wrap = der_seq(ci[1], 0xA0)
    if len(wrap) != 1:
        raise DERError("bad ContentInfo content")
    sd = der_seq(wrap[0])
    if len(sd) < 4 or der_int(sd[0]) != 3:
        raise DERError("SignedData version is not 3")
    digest_algs = {der_hash(a) for a in der_seq(sd[1], 0x31)}
    encap = der_seq(sd[2])
    if len(encap) != 2 or der_oid(encap[0]) != RFC3161_OID_TSTINFO:
        raise DERError("eContentType is not id-ct-TSTInfo")
    ec = der_seq(encap[1], 0xA0)
    if len(ec) != 1:
        raise DERError("bad eContent")
    econtent = der_prim(ec[0], 0x04, "eContent OCTET STRING")
    rest, certs = sd[3:], []
    if rest and rest[0][0] == 0xA0:
        certs = [c[2] for c in der_children(rest[0][1])]
        rest = rest[1:]
    if rest and rest[0][0] == 0xA1:
        rest = rest[1:]
    if len(rest) != 1:
        raise DERError("bad SignedData tail")
    signers = der_seq(rest[0], 0x31)
    if len(signers) != 1:
        raise DERError(f"exactly one SignerInfo required, got {len(signers)}")
    si = der_seq(signers[0])
    if len(si) not in (6, 7) or si[3][0] != 0xA0:
        raise DERError("SignerInfo without signedAttrs")
    version, sid = der_int(si[0]), si[1]
    digest = der_hash(si[2])
    if digest not in digest_algs:
        raise DERError("signer digest algorithm not listed in SignedData")
    signed_attrs = b"\x31" + si[3][2][1:]   # signature is over the SET OF, not the [0] IMPLICIT tag
    attrs = {}
    for a in der_children(si[3][1]):
        kids = der_seq(a)
        if len(kids) != 2:
            raise DERError("bad attribute")
        oid = der_oid(kids[0])
        if oid in attrs:
            raise DERError(f"duplicate signed attribute {oid}")
        attrs[oid] = der_seq(kids[1], 0x31)
    for oid in (RFC3161_OID_CONTENT_TYPE, RFC3161_OID_MESSAGE_DIGEST):
        if len(attrs.get(oid, ())) != 1:
            raise DERError(f"signed attribute {oid} missing or multi-valued")
    if der_oid(attrs[RFC3161_OID_CONTENT_TYPE][0]) != RFC3161_OID_TSTINFO:
        raise DERError("signed contentType is not id-ct-TSTInfo")
    ess = [o for o in (RFC3161_OID_SIGNING_CERT_V2, RFC3161_OID_SIGNING_CERT) if o in attrs]
    if not ess or any(len(attrs[o]) != 1 for o in ess):
        raise DERError("signingCertificate(V2) attribute missing or multi-valued")
    sig_oid, sig_params = der_algid(si[4], allow_params=True)
    if len(si) == 7 and si[6][0] != 0xA1:
        raise DERError("bad SignerInfo tail")
    if version == 1 and sid[0] == 0x30:
        sk = der_seq(sid)
        if len(sk) != 2:
            raise DERError("bad IssuerAndSerialNumber")
        want = ("issuer", sk[0][2], der_int(sk[1]))
    elif version == 3 and sid[0] == 0x80:
        want = ("ski", sid[1], None)
    else:
        raise DERError("bad SignerIdentifier")
    return {"tst": rfc3161_parse_tstinfo(econtent), "econtent": econtent, "certs": certs, "digest": digest,
            "signed_attrs": signed_attrs, "attrs": attrs, "ess": ess, "sig_oid": sig_oid, "sig_params": sig_params,
            "signature": der_prim(si[5], 0x04, "signature OCTET STRING"), "sid": want}


def rfc3161_signer_cert(tok):
    """The single certificate in the token that matches the SignerIdentifier."""
    from cryptography import x509
    kind, a, b = tok["sid"]
    hits = []
    for c in tok["certs"]:
        if kind == "issuer":
            if der_tbs_issuer_serial(c) == (a, b):
                hits.append(c)
        else:
            try:
                ski = x509.load_der_x509_certificate(c).extensions.get_extension_for_class(x509.SubjectKeyIdentifier)
            except x509.ExtensionNotFound:
                continue
            if ski.value.digest == a:
                hits.append(c)
    if len(hits) != 1:
        raise DERError(f"expected exactly one signer certificate in the token, found {len(hits)}")
    return hits[0]


def rfc3161_ess_bound(tok, cert_der):
    """Every signingCertificate(V2) attribute present names this certificate first."""
    for oid in tok["ess"]:
        first = der_seq(der_seq(der_seq(tok["attrs"][oid][0])[0])[0])
        if oid == RFC3161_OID_SIGNING_CERT_V2:
            alg = "sha256"
            if first and first[0][0] == 0x30:
                alg, first = der_hash(first[0]), first[1:]
        else:
            alg = "sha1"
        if not first or der_prim(first[0], 0x04, "certHash") != hashlib.new(alg, cert_der).digest():
            return False
    return True


def rfc3161_signature_valid(tok, cert):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    h = {"sha256": hashes.SHA256, "sha384": hashes.SHA384, "sha512": hashes.SHA512}[tok["digest"]]()
    pk, oid, sig, data = cert.public_key(), tok["sig_oid"], tok["signature"], tok["signed_attrs"]
    if oid == RFC3161_RSA or oid in RFC3161_RSA_SIGS:
        if (oid in RFC3161_RSA_SIGS and RFC3161_RSA_SIGS[oid] != tok["digest"]) or not isinstance(pk, rsa.RSAPublicKey):
            return False
        if tok["sig_params"] is not None and tok["sig_params"][2] != b"\x05\x00":
            return False
        pk.verify(sig, data, padding.PKCS1v15(), h)
        return True
    if oid == RFC3161_RSA_PSS:
        if not isinstance(pk, rsa.RSAPublicKey) or tok["sig_params"] is None:
            return False
        p = {n[0]: n for n in der_seq(tok["sig_params"])}
        if set(p) - {0xA0, 0xA1, 0xA2, 0xA3} or 0xA0 not in p or 0xA1 not in p:
            return False   # SHA-1 defaults are not accepted
        mgf_oid, mgf_params = der_algid(der_seq(p[0xA1], 0xA1)[0], allow_params=True)
        if (der_hash(der_seq(p[0xA0], 0xA0)[0]) != tok["digest"] or mgf_oid != RFC3161_MGF1 or mgf_params is None
                or der_hash(mgf_params) != tok["digest"]):
            return False
        if 0xA3 in p and der_int(der_seq(p[0xA3], 0xA3)[0]) != 1:
            return False
        salt = der_int(der_seq(p[0xA2], 0xA2)[0]) if 0xA2 in p else 20
        pk.verify(sig, data, padding.PSS(mgf=padding.MGF1(h), salt_length=salt), h)
        return True
    if oid in RFC3161_ECDSA_SIGS:
        if RFC3161_ECDSA_SIGS[oid] != tok["digest"] or not isinstance(pk, ec.EllipticCurvePublicKey) \
                or tok["sig_params"] is not None:
            return False
        pk.verify(sig, data, ec.ECDSA(h))
        return True
    return False


def rfc3161_verify_token(der, payload, nonce=None, pins=()):
    """Check a TimeStampToken over `payload` (the verifier's own recomputed bytes). Never raises.
    Boolean rfc3161_* checks must all be True; rfc3161_gen_time / rfc3161_tsa_cert_sha256 are informational."""
    checks = {}
    try:
        from cryptography import x509
        tok = rfc3161_parse_token(der)
        cert_der = rfc3161_signer_cert(tok)
        cert = x509.load_der_x509_certificate(cert_der)
    except Exception as e:
        return {"rfc3161_token_well_formed": False, "rfc3161_error": f"{type(e).__name__}: {e}"[:200]}
    tst = tok["tst"]
    checks["rfc3161_token_well_formed"] = True
    checks["rfc3161_imprint_matches"] = (tst["imprint_alg"] == "sha256" and isinstance(payload, (bytes, bytearray))
                                         and tst["imprint"] == hashlib.sha256(payload).digest())
    if nonce is not None:
        checks["rfc3161_nonce_matches"] = tst["nonce"] is not None and str(tst["nonce"]) == str(nonce)
    fpr = hashlib.sha256(cert_der).hexdigest()
    checks["rfc3161_tsa_pinned"] = fpr in {str(p).lower().replace(":", "") for p in pins or ()}
    try:
        checks["rfc3161_message_digest_matches"] = (
            der_prim(tok["attrs"][RFC3161_OID_MESSAGE_DIGEST][0], 0x04, "messageDigest")
            == hashlib.new(tok["digest"], tok["econtent"]).digest())
    except Exception:
        checks["rfc3161_message_digest_matches"] = False
    try:
        checks["rfc3161_signing_cert_bound"] = rfc3161_ess_bound(tok, cert_der)
    except Exception:
        checks["rfc3161_signing_cert_bound"] = False
    try:
        checks["rfc3161_signature_valid"] = rfc3161_signature_valid(tok, cert)
    except Exception:
        checks["rfc3161_signature_valid"] = False
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage)
        checks["rfc3161_tsa_cert_usage"] = (   # RFC 3161 2.3: timeStamping EKU, critical
            eku.critical and any(u.dotted_string == RFC3161_OID_EKU_TIMESTAMPING for u in eku.value)
            and cert.not_valid_before_utc <= tst["gen_time"] <= cert.not_valid_after_utc)
    except Exception:
        checks["rfc3161_tsa_cert_usage"] = False
    checks["rfc3161_gen_time"] = tst["gen_time"].isoformat()
    checks["rfc3161_gen_time_latest"] = (tst["gen_time"] + tst["accuracy"]).isoformat()   # genTime + accuracy
    checks["rfc3161_tsa_cert_sha256"] = fpr
    return checks


def rfc3161_check_record(field, payload, pins):
    """Checks for a record's `rfc3161` field. Never raises."""
    if not isinstance(field, dict):
        return {"rfc3161_record_well_formed": False}
    nonce = field.get("nonce")
    ok = (field.get("hash_alg") == "sha256" and isinstance(field.get("token_b64"), str)
          and (nonce is None or (isinstance(nonce, str) and nonce.isdigit())))
    checks = {"rfc3161_record_well_formed": ok}
    try:
        der = base64.b64decode(field.get("token_b64") or "", validate=True)
    except Exception:
        der = b""
    checks.update(rfc3161_verify_token(der, payload, nonce if ok else None, pins))
    return checks


def rfc3161_ok(checks):
    """True only when a token was checked and every boolean rfc3161_* check passed."""
    keys = [k for k in checks if k.startswith("rfc3161_") and k not in RFC3161_INFO_KEYS]
    return "rfc3161_token_well_formed" in checks and all(checks[k] is True for k in keys)


def rfc3161_verdict(checks):
    """Every non-informational check must be exactly True."""
    return all(v is True for k, v in checks.items() if k not in RFC3161_INFO_KEYS)


def rfc3161_apply_cutoff(checks, signer_time, not_after):
    """--anchored-not-after: the TSA genTime plus its stated accuracy (the latest time the token allows) when a
    valid pinned token is present, else the signer's clock."""
    if not_after is None:
        return
    use_tsa = rfc3161_ok(checks)
    checks["anchored_not_after_time_source"] = "rfc3161_gen_time" if use_tsa else "signer_clock"
    try:
        t = datetime.datetime.fromisoformat(str(checks["rfc3161_gen_time_latest"] if use_tsa else signer_time).replace("Z", "+00:00"))
        c = datetime.datetime.fromisoformat(str(not_after).replace("Z", "+00:00"))
        checks["anchored_not_after_cutoff"] = t.tzinfo is not None and c.tzinfo is not None and t <= c
    except Exception:
        checks["anchored_not_after_cutoff"] = False

def rfc3161_apply_required(checks, require, pins, not_after):
    """--require-tsa, implied by --anchored-not-after with a pinned TSA: a record without a token, or with a token
    that does not pass every check under a pinned TSA, fails (the token is unsigned, so it can be stripped)."""
    if require or (not_after is not None and any(pins or ())):
        checks["rfc3161_required"] = rfc3161_ok(checks)
# ---- END SHARED RFC3161 ----


def verify_anchor(anchor, evidence, trusted, tsa_trusted=(), not_after=None, require_tsa=False):
    from pqcrypto.sign import ml_dsa_65, slh_dsa_sha2_128f
    digest = hashlib.sha3_256(evidence).hexdigest()
    label = anchor.get("label", "")
    expected = f"AEGIS-REANCHOR-1|{digest}|{anchor.get('anchored_at_utc')}|{label}".encode()
    checks = {"evidence_hash_matches": digest == anchor.get("evidence_sha3_256"),
              "payload_binds_evidence": "|" not in label and anchor.get("payload", "").encode() == expected}
    for name, alg, field in (("ml_dsa_65", ml_dsa_65, "ml_dsa_65"), ("slh_dsa", slh_dsa_sha2_128f, "slh_dsa_sha2_128f")):
        try:
            pk = base64.b64decode(anchor[field]["public_key_b64"])
            checks[f"{name}_key_trusted"] = fp(pk) in trusted
            alg.verify(pk, expected, base64.b64decode(anchor[field]["signature_b64"]))
            checks[f"{name}_valid"] = True
        except Exception:
            checks.setdefault(f"{name}_key_trusted", False)
            checks[f"{name}_valid"] = False
    if "rfc3161" in anchor:
        checks.update(rfc3161_check_record(anchor["rfc3161"], expected, tsa_trusted))
    rfc3161_apply_cutoff(checks, anchor.get("anchored_at_utc"), not_after)
    rfc3161_apply_required(checks, require_tsa, tsa_trusted, not_after)
    return rfc3161_verdict(checks), checks


REANCHOR3_DOMAIN = b"AEGIS-REANCHOR-ARTIFACT-3\n"


def _parse_utc(s):
    import datetime
    d = datetime.datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    if d.tzinfo is None:
        raise ValueError("timestamp without timezone")
    return d


def verify_reanchor_artifact(record, artifact, trusted, classical_trusted, not_after=None, tsa_trusted=(),
                             require_tsa=False):
    """Anchor format 3. Every check is recomputed; a missing field is a failure, never a skip."""
    from pqcrypto.sign import ml_dsa_65, slh_dsa_sha2_128f
    checks = {}
    st = record.get("statement") if isinstance(record, dict) else None
    if not isinstance(st, dict):
        return False, {"format_3": False}
    art, cl, tr = st.get("artifact"), st.get("classical"), st.get("trust_root")
    art, cl, tr = (x if isinstance(x, dict) else {} for x in (art, cl, tr))
    if not isinstance(record.get("payload"), str):
        checks["payload_is_string"] = False
    checks["format_3"] = record.get("anchor_version") == "3" and st.get("anchor_version") == "3"
    try:
        msg = REANCHOR3_DOMAIN + hashlib.sha3_256(canonical_json(st)).hexdigest().encode()
    except (TypeError, ValueError):
        return False, {"format_3": False, "statement_serializable": False}
    checks["payload_recomputed_matches"] = str(record.get("payload")).encode() == msg
    checks["artifact_hash_matches"] = (art.get("sha3_256") == hashlib.sha3_256(artifact).hexdigest()
                                       and art.get("sha256") == hashlib.sha256(artifact).hexdigest()
                                       and art.get("bytes") == len(artifact))
    for name, alg, field, tr_key in (("ml_dsa_65", ml_dsa_65, "ml_dsa_65", "ml_dsa_65_key_id"),
                                     ("slh_dsa", slh_dsa_sha2_128f, "slh_dsa_sha2_128f", "slh_dsa_sha2_128f_key_id")):
        try:
            pk = base64.b64decode(record[field]["public_key_b64"])
            checks[f"{name}_key_pinned"] = fp(pk) in trusted
            checks[f"{name}_key_bound_in_statement"] = fp(pk) == tr.get(tr_key)
            alg.verify(pk, msg, base64.b64decode(record[field]["signature_b64"]))
            checks[f"{name}_valid"] = True
        except Exception:
            checks.setdefault(f"{name}_key_pinned", False)
            checks.setdefault(f"{name}_key_bound_in_statement", False)
            checks[f"{name}_valid"] = False
    # The old classical signature: recheck it here, independent of what the signer claims.
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        cpk, csig = base64.b64decode(cl["public_key_b64"]), base64.b64decode(cl["signature_b64"])
        checks["classical_algorithm_ed25519"] = cl.get("algorithm") == "Ed25519" and cl.get("signed_message") == "exact artifact bytes"
        checks["classical_key_fingerprint_bound"] = fp(cpk) == cl.get("key_fingerprint_sha3_256")
        checks["classical_key_pinned"] = fp(cpk) in classical_trusted
        checks["classical_signature_hash_bound"] = hashlib.sha3_256(csig).hexdigest() == cl.get("signature_sha3_256")
        Ed25519PublicKey.from_public_bytes(cpk).verify(csig, artifact)
        checks["classical_signature_still_valid"] = True
    except Exception:
        for k in ("classical_algorithm_ed25519", "classical_key_fingerprint_bound", "classical_key_pinned",
                  "classical_signature_hash_bound"):
            checks.setdefault(k, False)
        checks["classical_signature_still_valid"] = False
    ts = st.get("anchored_at_utc")
    expected_text = (f"From {ts}, the ML-DSA-65 key {tr.get('ml_dsa_65_key_id')} and the SLH-DSA-SHA2-128f key "
                     f"{tr.get('slh_dsa_sha2_128f_key_id')} are the trust root for this artifact. The Ed25519 signature by key "
                     f"{cl.get('key_fingerprint_sha3_256')} verified under a pinned key at that time and is kept "
                     "as history; after this time it must not be accepted on its own.")
    checks["trust_root_statement_matches"] = tr.get("from_utc") == ts and tr.get("statement") == expected_text
    if "rfc3161" in record:
        checks.update(rfc3161_check_record(record["rfc3161"], msg, tsa_trusted))   # imprint over the RECOMPUTED payload
    rfc3161_apply_cutoff(checks, ts, not_after)
    rfc3161_apply_required(checks, require_tsa, tsa_trusted, not_after)
    return rfc3161_verdict(checks), checks


def _is_hex(s, lo, hi):
    return lo <= len(s) <= hi and all(c in "0123456789abcdefABCDEF" for c in s)


class _Usage(Exception):
    pass


def _dispatch(args, trusted, classical, any_verdict, allow_override, require_scope, not_after, policy, tsa=(),
              require_tsa=False):
    if len(args) >= 2 and args[0] == "bundle":
        with open(args[1]) as f:
            return verify_bundle(json.load(f), trusted, any_verdict, allow_override, require_scope, policy)
    if len(args) >= 3 and args[0] == "anchor":
        with open(args[1]) as f, open(args[2], "rb") as e:
            anchor = json.load(f)
            if not isinstance(anchor, dict):
                return False, {"record_is_object": False}
            return verify_anchor(anchor, e.read(), trusted, tsa, not_after, require_tsa)
    if len(args) >= 3 and args[0] == "reanchor-artifact":
        if len(args) != 3 or any_verdict:
            raise _Usage(f"unexpected arguments for reanchor-artifact: {args[3:]}")
        if not classical:
            raise _Usage("no classical key pinned: pass --classical-trust <fingerprint> or set AEGIS_CLASSICAL_TRUSTED_KEYS")
        with open(args[1]) as f, open(args[2], "rb") as a:
            return verify_reanchor_artifact(json.load(f), a.read(), trusted, classical, not_after, tsa, require_tsa)
    return None, None


def main(argv):
    trusted = {t.strip().lower() for t in os.environ.get("AEGIS_TRUSTED_KEYS", "").split(",") if t.strip()}
    classical = {t.strip().lower() for t in os.environ.get("AEGIS_CLASSICAL_TRUSTED_KEYS", "").split(",") if t.strip()}
    tsa = {t.strip().lower().replace(":", "") for t in os.environ.get("AEGIS_TSA_TRUSTED_CERTS", "").split(",") if t.strip()}
    args, any_verdict, allow_override, require_scope, not_after, i = [], False, False, None, None, 0
    policy, require_tsa = {}, False
    while i < len(argv):
        if argv[i] in ("--min-mutation-score", "--max-equivalent", "--min-mutants", "--base-commit",
                       "--max-baseline-failures"):
            if i + 1 >= len(argv):
                print(f"{argv[i]} needs a value"); return 2
            key = argv[i][2:].replace("-", "_")
            try:
                policy[key] = (float(argv[i + 1]) if key == "min_mutation_score" else
                               argv[i + 1] if key == "base_commit" else int(argv[i + 1]))
            except ValueError:
                print(f"{argv[i]}: invalid value {argv[i + 1]!r}"); return 2
            if key == "min_mutation_score" and not 0 <= policy[key] <= 1:
                print("--min-mutation-score must be between 0 and 1"); return 2
            if key in ("min_mutants", "max_equivalent", "max_baseline_failures") and policy[key] < 0:
                print(f"{argv[i]} must not be negative"); return 2
            if key == "base_commit" and not _is_hex(policy[key], 7, 64):
                print("--base-commit must be 7-64 hex characters"); return 2
            i += 2; continue
        if argv[i] == "--require-policy":
            if i + 1 >= len(argv):
                print("--require-policy needs a value"); return 2
            if argv[i + 1] not in POLICY_PROFILES:
                print(f"--require-policy must be one of {', '.join(POLICY_PROFILES)}"); return 2
            policy["require_policy"] = argv[i + 1]
            i += 2; continue
        if argv[i] == "--require-rollout":
            if i + 1 >= len(argv):
                print("--require-rollout needs a value"); return 2
            if argv[i + 1] not in ("staged", "cutover", "any"):
                print("--require-rollout must be staged, cutover or any"); return 2
            policy["require_rollout"] = argv[i + 1]
            i += 2; continue
        if argv[i] in ("--trust", "--classical-trust", "--tsa-trust", "--anchored-not-after", "--require-scope"):
            if i + 1 >= len(argv):
                print(f"{argv[i]} needs a value"); return 2
            v = argv[i + 1]
            if argv[i] == "--trust": trusted.add(v.lower())
            elif argv[i] == "--classical-trust": classical.add(v.lower())
            elif argv[i] == "--tsa-trust":
                v = v.lower().replace(":", "")
                if not _is_hex(v, 64, 64):
                    print("--tsa-trust must be the 64-hex SHA-256 of the TSA signing certificate DER"); return 2
                tsa.add(v)
            elif argv[i] == "--require-scope":
                if not _is_hex(v, 64, 64):
                    print("--require-scope must be a 64-hex SHA3-256 scope hash"); return 2
                require_scope = v
            else:
                try:
                    _parse_utc(v)
                except ValueError:
                    print("--anchored-not-after must be an ISO 8601 time with a timezone"); return 2
                not_after = v
            i += 2; continue
        if argv[i] == "--any-verdict":
            any_verdict = True
        elif argv[i] == "--require-system-gates":
            policy["require_system_gates"] = True
        elif argv[i] == "--require-tsa":
            require_tsa = True
        elif argv[i] == "--allow-scope-override":
            allow_override = True
        else:
            args.append(argv[i])
        i += 1
    if not trusted:
        print("no trusted signer pinned: pass --trust <fingerprint> or set AEGIS_TRUSTED_KEYS"); return 2
    if policy and (not args or args[0] != "bundle"):
        print("policy flags apply to bundles only"); return 2
    if require_tsa and (not args or args[0] not in ("anchor", "reanchor-artifact")):
        print("--require-tsa applies to anchor and reanchor-artifact only"); return 2
    try:
        ok, checks = _dispatch(args, trusted, classical, any_verdict, allow_override, require_scope, not_after, policy, tsa,
                               require_tsa)
    except _Usage as e:
        print(e); return 2
    except (OSError, ValueError, TypeError, KeyError, AttributeError, IndexError) as e:
        # A malformed record never produces a traceback: it fails, with the error type only.
        ok, checks = False, {"record_well_formed": False, "error": type(e).__name__}
    if checks is None:
        print(__doc__); return 2
    print(json.dumps(checks, indent=2)); print("VERIFIED" if ok else "FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
