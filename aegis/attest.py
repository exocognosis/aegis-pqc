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
import datetime, hashlib, json

BUNDLE_VERSION = "1.0"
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


def leaves_for(inventory, plan):
    return [canonical_json(f) for f in inventory["findings"]] + [canonical_json(s) for s in plan["steps"]]


def signing_message(body):
    return SIG_DOMAIN + hashlib.sha3_256(canonical_json(body)).hexdigest().encode()


def fingerprint(public_key: bytes) -> str:
    return hashlib.sha3_256(public_key).hexdigest()


def bundle(inventory, plan, mutation_result=None):
    """Build and sign a bundle. mutation_result=None means no migration ran
    (inventory-only scan): the verdict can never be SHIP in that case."""
    from . import __version__
    leaves = leaves_for(inventory, plan)
    if mutation_result is None:
        verdict = "INVENTORY-ONLY - no migration executed, nothing to ship"
    elif mutation_result.get("passed"):
        verdict = "SHIP"
    else:
        verdict = "HOLD - mutation gate not passed"
    body = {
        "bundle_version": BUNDLE_VERSION,
        "tool": "aegis-pqc",
        "tool_version": __version__,
        "created_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "merkle_tree": "RFC6962-SHA3-256",
        "merkle_root": merkle_root(leaves),
        "leaf_count": len(leaves),
        "plan_hash": hashlib.sha3_256(canonical_json(plan)).hexdigest(),
        "inventory_hash": hashlib.sha3_256(canonical_json(inventory)).hexdigest(),
        "standards_coverage": {
            "FIPS 203": "ML-KEM-768 key establishment",
            "FIPS 204": "ML-DSA-65 signatures + bundle signing",
            "FIPS 205": "SLH-DSA-SHA2-128f long-lived anchors (see aegis reanchor)",
        },
        "mutation_gate": mutation_result,
        "verdict": verdict,
    }
    try:
        from .signing import sign_message
        sig = sign_message(signing_message(body))
    except Exception as e:
        sig = {"algorithm": "ML-DSA-65 (FIPS 204)", "status": f"UNSIGNED - {type(e).__name__}: {e}"}
        if verdict == "SHIP":
            # No attestation, no ship: an unsigned bundle can never carry SHIP.
            body["verdict"] = "HOLD - bundle unsigned (run `python -m aegis keygen`)"
    return {**body, "signature": sig}
