"""Transparency-log co-signing for re-anchors (opt-in): a Sigstore Rekor `hashedrekord` entry.

`aegis reanchor <file> --rekor URL` logs the SHA-256 of the exact anchor payload in a Rekor log
and stores the log's answer as the unsigned `rekor` field of the anchor record. Only that
digest and a witness public key are published (not the evidence, its hash or the label). Nothing
is sent unless --rekor is given; there is no default log.

Rekor cannot verify ML-DSA or SLH-DSA, so the entry is signed by a separate ECDSA P-256 witness
key (`rekor-witness.key.json` under AEGIS_HOME, created on first use). The FIPS 204/205
signatures in the record are unchanged; the log entry adds a public, append-only inclusion
record with the log's own timestamp.

Verification is offline:
  - the entry body is a hashedrekord over sha256(payload) of this record (rekor_body_binds_payload)
  - the witness signature in the body verifies over the payload (rekor_witness_signature_valid)
  - the RFC 6962 inclusion proof leads from the entry's leaf to the logged root (rekor_inclusion_proof_valid)
  - the signed entry timestamp verifies under a pinned Rekor public key, and the log id is that
    key's SHA-256 (rekor_set_valid, rekor_log_pinned)
Not checked: the checkpoint's signed tree head against a witness network, or consistency with a
later tree. Pin the log key with --rekor-key PEM (or AEGIS_REKOR_KEYS, a comma-separated list of
PEM paths)."""
from __future__ import annotations

import base64
import hashlib
import json
import os

from . import keystore

WITNESS_KEY_FILE = "rekor-witness.key.json"
INFO_KEYS = frozenset({"rekor_integrated_time", "rekor_log_index", "rekor_error"})
MAX_RESPONSE = 1 << 20


class RekorError(Exception):
    pass


# ---- RFC 6962 / 9162 Merkle tree -----------------------------------------------------------------------------------
def leaf_hash(entry: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + entry).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def verify_inclusion(index: int, size: int, leaf: bytes, proof: list, root: bytes) -> bool:
    """RFC 9162 section 2.1.3.2."""
    if not (0 <= index < size):
        return False
    fn, sn, r = index, size - 1, leaf
    for p in proof:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            if not fn & 1:
                while not fn & 1 and fn != 0:
                    fn >>= 1; sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1; sn >>= 1
    return sn == 0 and r == root


# ---- witness key ---------------------------------------------------------------------------------------------------
def _witness():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    try:
        d = keystore.load(WITNESS_KEY_FILE)
    except keystore.KeyMissing:
        k = ec.generate_private_key(ec.SECP256R1())
        pem = k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()).decode()
        keystore.write_new(WITNESS_KEY_FILE, {"created_at_utc": keystore.now(), "private_key_pem": pem})
        d = keystore.load(WITNESS_KEY_FILE)
    return serialization.load_pem_private_key(d["private_key_pem"].encode(), None)


def _pub_pem(key) -> bytes:
    from cryptography.hazmat.primitives import serialization
    return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def proposed_entry(payload: bytes, key) -> dict:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    sig = key.sign(payload, ec.ECDSA(hashes.SHA256()))
    return {"apiVersion": "0.0.1", "kind": "hashedrekord",
            "spec": {"data": {"hash": {"algorithm": "sha256", "value": hashlib.sha256(payload).hexdigest()}},
                     "signature": {"content": base64.b64encode(sig).decode(),
                                   "publicKey": {"content": base64.b64encode(_pub_pem(key.public_key())).decode()}}}}


# ---- transport -----------------------------------------------------------------------------------------------------
def http_transport(url: str, entry: dict, timeout: float = 30) -> dict:
    import urllib.request
    if not url.lower().startswith("https://"):
        raise RekorError("Rekor URL must be https://")
    req = urllib.request.Request(url.rstrip("/") + "/api/v1/log/entries", data=json.dumps(entry).encode(),
                                 method="POST", headers={"Content-Type": "application/json",
                                                         "Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 (scheme checked above)
        body = resp.read(MAX_RESPONSE + 1)
    if len(body) > MAX_RESPONSE:
        raise RekorError("Rekor response larger than 1 MiB")
    return json.loads(body)


TRANSPORT = http_transport  # injectable: tests replace it, so they never use the network


def log(payload: bytes, url: str, transport=None) -> dict:
    """Submit a hashedrekord over `payload` and return the record field. The answer is checked for
    binding and inclusion here; the log key is pinned at verification time. Raises RekorError."""
    entry = proposed_entry(payload, _witness())
    try:
        resp = (transport or TRANSPORT)(url, entry)
        (uuid, e), = resp.items()
        v, p = e["verification"], e["verification"]["inclusionProof"]
        field = {"rekor_url": url, "uuid": uuid, "body_b64": e["body"], "integrated_time": int(e["integratedTime"]),
                 "log_id": e["logID"], "log_index": int(e["logIndex"]),
                 "signed_entry_timestamp_b64": v["signedEntryTimestamp"],
                 "inclusion_proof": {"log_index": int(p["logIndex"]), "tree_size": int(p["treeSize"]),
                                     "root_hash": p["rootHash"], "hashes": list(p["hashes"])}}
    except RekorError:
        raise
    except Exception as ex:
        raise RekorError(f"Rekor submission to {url} failed: {type(ex).__name__}: {ex}") from ex
    bad = [k for k, val in check_record(field, payload, pins=()).items()
           if k not in INFO_KEYS and k not in ("rekor_set_valid", "rekor_log_pinned") and val is not True]
    if bad:
        raise RekorError(f"Rekor answer from {url} failed checks: {', '.join(bad)}")
    return field


# ---- verification --------------------------------------------------------------------------------------------------
def _load_pub(pem: bytes):
    from cryptography.hazmat.primitives import serialization
    return serialization.load_pem_public_key(pem)


def _spki_sha256(key) -> str:
    from cryptography.hazmat.primitives import serialization
    return hashlib.sha256(key.public_bytes(serialization.Encoding.DER,
                                           serialization.PublicFormat.SubjectPublicKeyInfo)).hexdigest()


def _ecdsa_ok(key, sig: bytes, data: bytes) -> bool:
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    try:
        key.verify(sig, data, ec.ECDSA(hashes.SHA256())); return True
    except Exception:
        return False


def set_payload(field: dict) -> bytes:
    """The canonical JSON Rekor signs as the signed entry timestamp."""
    return json.dumps({"body": field["body_b64"], "integratedTime": field["integrated_time"],
                       "logID": field["log_id"], "logIndex": field["log_index"]},
                      sort_keys=True, separators=(",", ":")).encode()


def check_record(field, payload: bytes, pins) -> dict:
    """pins: PEM bytes of trusted Rekor log public keys."""
    c: dict = {}
    try:
        body = base64.b64decode(field["body_b64"])
        entry = json.loads(body)
        spec = entry["spec"]
        c["rekor_body_binds_payload"] = (entry.get("kind") == "hashedrekord"
                                         and spec["data"]["hash"]["algorithm"] == "sha256"
                                         and spec["data"]["hash"]["value"] == hashlib.sha256(payload).hexdigest())
        wkey = _load_pub(base64.b64decode(spec["signature"]["publicKey"]["content"]))
        c["rekor_witness_signature_valid"] = _ecdsa_ok(wkey, base64.b64decode(spec["signature"]["content"]), payload)
        p = field["inclusion_proof"]
        c["rekor_inclusion_proof_valid"] = verify_inclusion(
            p["log_index"], p["tree_size"], leaf_hash(body), [bytes.fromhex(h) for h in p["hashes"]],
            bytes.fromhex(p["root_hash"]))
        keys = [_load_pub(k) for k in pins]
        match = [k for k in keys if _spki_sha256(k) == field["log_id"]]
        c["rekor_log_pinned"] = bool(match)
        sset = base64.b64decode(field["signed_entry_timestamp_b64"])
        c["rekor_set_valid"] = any(_ecdsa_ok(k, sset, set_payload(field)) for k in match)
        c["rekor_integrated_time"] = field["integrated_time"]
        c["rekor_log_index"] = field["log_index"]
    except Exception as ex:
        for k in ("rekor_body_binds_payload", "rekor_witness_signature_valid", "rekor_inclusion_proof_valid",
                  "rekor_log_pinned", "rekor_set_valid"):
            c.setdefault(k, False)
        c["rekor_error"] = f"{type(ex).__name__}: {ex}"
    return c


def ok(checks) -> bool:
    keys = [k for k in checks if k.startswith("rekor_") and k not in INFO_KEYS]
    return "rekor_set_valid" in checks and all(checks[k] is True for k in keys)


def pins_from_env() -> list:
    out = []
    for p in os.environ.get("AEGIS_REKOR_KEYS", "").split(","):
        if p.strip():
            with open(os.path.expanduser(p.strip()), "rb") as f:
                out.append(f.read())
    return out
