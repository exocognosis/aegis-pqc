#!/usr/bin/env python3
"""Aegis-PQC standalone verifier. Single file, no Aegis install required.
Requires only: pip install pqcrypto

Usage:
  python3 aegis-verify.py bundle <aegis-run.json | bundle.json> --trust <fp> [--trust <fp>...] [--any-verdict]
  python3 aegis-verify.py anchor <anchor.json> <evidence-file> --trust <ml-fp> --trust <slh-fp>

Trusted signer fingerprints (SHA3-256 of the raw public key, hex) come from
--trust or AEGIS_TRUSTED_KEYS (comma separated). Without a pinned key nothing
verifies: a key embedded in the record proves nothing about who signed it.

Bundle checks: ML-DSA-65 signature over the full canonical bundle body (any
edited field fails), signer pinned, and when the run record carries them,
inventory hash, plan hash and RFC 6962 Merkle root recomputed. By default the
verdict must also be SHIP; --any-verdict checks authenticity only.
Exit code 0 = verified, 1 = failed, 2 = usage."""
import base64, hashlib, json, os, sys

SIG_DOMAIN = b"AEGIS-BUNDLE-v1\n"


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


def verify_bundle(data, trusted, any_verdict=False):
    run = data if "bundle" in data else {"bundle": data}
    b = run["bundle"]; checks = {}
    sig = b.get("signature") or {}
    checks["signed"] = sig.get("status") == "SIGNED"
    try:
        pk = base64.b64decode(sig["public_key_b64"])
        checks["signer_pinned"] = fp(pk) in trusted
        from pqcrypto.sign import ml_dsa_65
        body = {k: v for k, v in b.items() if k != "signature"}
        msg = SIG_DOMAIN + hashlib.sha3_256(canonical_json(body)).hexdigest().encode()
        ml_dsa_65.verify(pk, msg, base64.b64decode(sig["signature_b64"]))
        checks["ml_dsa_65_signature_over_bundle"] = True
    except Exception:
        checks.setdefault("signer_pinned", False)
        checks["ml_dsa_65_signature_over_bundle"] = False
    inv, pl = run.get("inventory"), run.get("plan")
    if inv is not None:
        checks["inventory_hash_matches"] = hashlib.sha3_256(canonical_json(inv)).hexdigest() == b.get("inventory_hash")
    if pl is not None:
        checks["plan_hash_matches"] = hashlib.sha3_256(canonical_json(pl)).hexdigest() == b.get("plan_hash")
    if inv is not None and pl is not None:
        leaves = [canonical_json(f) for f in inv["findings"]] + [canonical_json(s) for s in pl["steps"]]
        checks["merkle_root_recomputed_matches"] = merkle_root(leaves) == b.get("merkle_root")
    authentic = all(v is True for v in checks.values())
    checks["verdict"] = b.get("verdict")
    ok = authentic and (any_verdict or str(b.get("verdict", "")).startswith("SHIP"))
    return ok, checks


def verify_anchor(anchor, evidence, trusted):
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
    return all(checks.values()), checks


def main(argv):
    trusted = {t.strip().lower() for t in os.environ.get("AEGIS_TRUSTED_KEYS", "").split(",") if t.strip()}
    args, any_verdict, i = [], False, 0
    while i < len(argv):
        if argv[i] == "--trust" and i + 1 < len(argv):
            trusted.add(argv[i + 1].lower()); i += 2; continue
        if argv[i] == "--any-verdict":
            any_verdict = True
        else:
            args.append(argv[i])
        i += 1
    if not trusted:
        print("no trusted signer pinned: pass --trust <fingerprint> or set AEGIS_TRUSTED_KEYS"); return 2
    if len(args) >= 2 and args[0] == "bundle":
        with open(args[1]) as f:
            ok, checks = verify_bundle(json.load(f), trusted, any_verdict)
    elif len(args) >= 3 and args[0] == "anchor":
        with open(args[1]) as f, open(args[2], "rb") as e:
            ok, checks = verify_anchor(json.load(f), e.read(), trusted)
    else:
        print(__doc__); return 2
    print(json.dumps(checks, indent=2)); print("VERIFIED" if ok else "FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
