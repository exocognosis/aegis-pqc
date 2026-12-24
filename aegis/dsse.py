"""DSSE envelope carrying an in-toto Statement v1 whose predicate is a signed Aegis bundle.

Lets supply-chain tooling that speaks in-toto/DSSE (policy engines, attestation stores, Sigstore-style
pipelines) carry Aegis evidence without learning the Aegis format. Two signatures, one key:
- the inner Aegis bundle keeps its own ML-DSA-65 signature (verifiable with tools/aegis-verify.py);
- the envelope is signed with ML-DSA-65 over DSSE PAE(payloadType, payload), keyid = signer fingerprint.

Verification requires a pinned fingerprint, as everywhere in Aegis: the public key is taken from the inner bundle
and used only if its fingerprint equals the envelope keyid AND is pinned. Signing uses the local key file; the AWS
KMS backend signs RAW messages of at most 4096 bytes, which a DSSE payload exceeds, so it is refused here."""
from __future__ import annotations

import base64
import json
import os

from .attest import canonical_json, fingerprint

PAYLOAD_TYPE = "application/vnd.in-toto+json"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://github.com/exocognosis/aegis-pqc/blob/main/docs/ATTESTATION-FORMAT.md#bundle-v1"


def pae(payload_type: str, payload: bytes) -> bytes:
    """DSSE v1 pre-authentication encoding."""
    t = payload_type.encode()
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(payload), payload)


def statement(run: dict) -> dict:
    """in-toto Statement for a run record ({"bundle": ...}) or a bare bundle."""
    b = run.get("bundle", run)
    subj = b.get("subject") or {}
    head = (subj.get("head") or {}).get("tree_sha3")
    if head:
        digest = {"sha3_256": head}
        base = (subj.get("base") or {}).get("git_commit")
        repo = subj.get("repo")
        # `aegis remediate` records the repository as a string (remote URL or directory name); accept {"url": ...} too.
        repo = (repo.get("url") if isinstance(repo, dict) else repo) or "repository"
        name = f"{repo}#{subj.get('work_item', '')}".rstrip("#")
        subjects = [{"name": name, "digest": digest}]
        if base:
            subjects.append({"name": name + "@base", "digest": {"gitCommit": base}})
    else:  # inventory-only bundle: the subject is the scanned inventory
        subjects = [{"name": "aegis-inventory", "digest": {"sha3_256": b["inventory_hash"]}}]
    return {"_type": STATEMENT_TYPE, "subject": subjects, "predicateType": PREDICATE_TYPE, "predicate": b}


def envelope(run: dict) -> dict:
    if os.environ.get("AEGIS_SIGNER") == "kms":
        raise RuntimeError("DSSE export signs with the local key file; the KMS backend is limited to 4096-byte messages")
    from .signing import _ml, algorithm_of, load_keypair
    b = run.get("bundle", run)
    if (b.get("signature") or {}).get("status") != "SIGNED":
        raise ValueError("refusing to wrap an unsigned bundle")
    alg = algorithm_of(base64.b64decode(b["signature"]["public_key_b64"]))  # the same key signs both layers
    pk, sk = load_keypair(alg)
    if fingerprint(pk) != b["signature"].get("key_id"):
        raise ValueError("the local signing key is not the key that signed this bundle")
    payload = canonical_json(statement(run))
    sig = _ml(alg).sign(sk, pae(PAYLOAD_TYPE, payload))
    return {"payloadType": PAYLOAD_TYPE, "payload": base64.b64encode(payload).decode(),
            "signatures": [{"keyid": fingerprint(pk), "sig": base64.b64encode(sig).decode()}]}


def verify(env: dict, trusted, max_baseline_failures: int = 0) -> tuple[bool, dict]:
    """Envelope signature (pinned), statement shape, and the inner Aegis bundle signature. The inner bundle is
    judged by signing.verify_bundle, so a format 1.4 bundle needs max_baseline_failures >= its tolerated count."""
    from .signing import verify_bundle, verify_raw
    trusted = {t.lower() for t in trusted}
    from .attest import baseline_failures_rejection
    baseline_failures_rejection(None, max_baseline_failures)  # a bad allowance is a usage error, not a failed check
    checks = {"payload_type": env.get("payloadType") == PAYLOAD_TYPE}
    try:
        payload = base64.b64decode(env["payload"], validate=True)
        st = json.loads(payload)
        checks["statement_type"] = st.get("_type") == STATEMENT_TYPE and st.get("predicateType") == PREDICATE_TYPE
        b = st["predicate"]
        pk = base64.b64decode(b["signature"]["public_key_b64"])
        kid = fingerprint(pk)
        checks["signer_pinned"] = kid in trusted
        sigs = [s for s in env.get("signatures", []) if s.get("keyid") == kid]
        ok_sig = False
        for s in sigs:
            try:
                verify_raw(pk, pae(env["payloadType"], payload), base64.b64decode(s["sig"]))
                ok_sig = True; break
            except Exception:
                continue
        checks["envelope_signature"] = ok_sig
        checks["inner_bundle"], why = verify_bundle(b, list(trusted), max_baseline_failures)
        if not checks["inner_bundle"]:
            checks["inner_bundle_reason"] = why
        checks["subject_matches_bundle"] = st["subject"] == statement(b)["subject"]
    except Exception as e:
        checks["decode"] = f"failed: {type(e).__name__}"
    ok = all(v is True for v in checks.values())
    return ok, checks




# ADR 0001 Phase 4 signing hook. `aegis-core dsse-pae` emits the bytes; something outside the Core signs them; and
# `aegis-core dsse-envelope` assembles the envelope. These two functions are the software fallback and the verifier.
SOFTWARE_KEYID_PREFIX = "software-key/ml-dsa-65/"


def sign_pae_software(pae_bytes: bytes) -> tuple[str, bytes]:
    """Sign PAE bytes with the local ML-DSA-65 key file. The keyid says `software-key`: a key file is not a
    CMVP-validated module, whatever library performs the arithmetic. Refuses KMS, as envelope() does."""
    if os.environ.get("AEGIS_SIGNER") == "kms":
        raise RuntimeError("the software signing hook uses the local key file; KMS is limited to 4096-byte messages")
    if not pae_bytes.startswith(b"DSSEv1 "):
        raise ValueError("not DSSE v1 PAE bytes (expected the output of aegis-core dsse-pae)")
    from pqcrypto.sign import ml_dsa_65

    from .signing import load_keypair
    pk, sk = load_keypair()
    return SOFTWARE_KEYID_PREFIX + fingerprint(pk), ml_dsa_65.sign(sk, pae_bytes)


def verify_detached(env: dict, public_key: bytes, trusted) -> tuple[bool, dict]:
    """An envelope assembled by aegis-core dsse-envelope: ML-DSA-65 over PAE(payloadType, payload), by a public key
    whose fingerprint is pinned and named by the signature's keyid (bare or with the software-key prefix)."""
    from pqcrypto.sign import ml_dsa_65
    fp = fingerprint(public_key)
    checks = {"signer_pinned": fp in {t.lower() for t in trusted}}
    try:
        payload = base64.b64decode(env["payload"], validate=True)
        msg = pae(env["payloadType"], payload)
        ok = False
        for s in env.get("signatures", []):
            kid = s.get("keyid", "")
            if kid not in (fp, SOFTWARE_KEYID_PREFIX + fp):
                continue
            try:
                ml_dsa_65.verify(public_key, msg, base64.b64decode(s["sig"], validate=True))
                ok = True
                checks["key_label"] = "software-key" if kid.startswith(SOFTWARE_KEYID_PREFIX) else "unlabelled"
                break
            except Exception:
                continue
        checks["envelope_signature"] = ok
    except Exception as e:
        checks["decode"] = f"failed: {type(e).__name__}"
    return all(v is True for k, v in checks.items() if k != "key_label"), checks
