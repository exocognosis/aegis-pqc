"""Rekor co-signing for re-anchors, against an in-process fake log (never the network)."""
import base64
import copy
import hashlib
import json

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from aegis import rekor
from aegis.reanchor import reanchor, verify_anchor


def _mth(leaves):
    if len(leaves) == 1:
        return leaves[0]
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return rekor.node_hash(_mth(leaves[:k]), _mth(leaves[k:]))


def _path(m, leaves):
    """RFC 6962 audit path PATH(m, D[n]) over leaf hashes."""
    if len(leaves) == 1:
        return []
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    if m < k:
        return _path(m, leaves[:k]) + [_mth(leaves[k:])]
    return _path(m - k, leaves[k:]) + [_mth(leaves[:k])]


class FakeRekor:
    def __init__(self, size=7, index=4):
        self.key = ec.generate_private_key(ec.SECP256R1())
        der = self.key.public_key().public_bytes(serialization.Encoding.DER,
                                                 serialization.PublicFormat.SubjectPublicKeyInfo)
        self.log_id = hashlib.sha256(der).hexdigest()
        self.pem = self.key.public_key().public_bytes(serialization.Encoding.PEM,
                                                      serialization.PublicFormat.SubjectPublicKeyInfo)
        self.size, self.index, self.calls = size, index, []

    def __call__(self, url, entry):
        self.calls.append((url, entry))
        body = json.dumps(entry, sort_keys=True, separators=(",", ":")).encode()
        leaves = [rekor.leaf_hash(b"other-%d" % i) for i in range(self.size)]
        leaves[self.index] = rekor.leaf_hash(body)
        field = {"body_b64": base64.b64encode(body).decode(), "integrated_time": 1765500000,
                 "log_id": self.log_id, "log_index": 1000 + self.index}
        sset = self.key.sign(rekor.set_payload(field), ec.ECDSA(hashes.SHA256()))
        return {"uuid-1": {"body": field["body_b64"], "integratedTime": field["integrated_time"],
                           "logID": self.log_id, "logIndex": field["log_index"],
                           "verification": {"signedEntryTimestamp": base64.b64encode(sset).decode(),
                                            "inclusionProof": {"logIndex": self.index, "treeSize": self.size,
                                                               "rootHash": _mth(leaves).hex(),
                                                               "hashes": [h.hex() for h in _path(self.index, leaves)],
                                                               "checkpoint": "unused"}}}}


@pytest.mark.parametrize("size", [1, 2, 3, 5, 8, 13])
def test_inclusion_proof_every_index(size):
    leaves = [rekor.leaf_hash(b"%d" % i) for i in range(size)]
    root = _mth(leaves)
    for m in range(size):
        assert rekor.verify_inclusion(m, size, leaves[m], _path(m, leaves), root)
        assert not rekor.verify_inclusion(m, size, rekor.leaf_hash(b"x"), _path(m, leaves), root)
        if size > 1:
            assert not rekor.verify_inclusion((m + 1) % size, size, leaves[m], _path(m, leaves), root)


def _anchor(fake):
    return reanchor(b"evidence bytes", label="e.bin", rekor_url="https://rekor.example", rekor_transport=fake)


def test_reanchor_with_rekor_verifies_under_pinned_log(aegis_home):
    fake = FakeRekor()
    a = _anchor(fake)
    url, entry = fake.calls[0]
    assert url == "https://rekor.example" and entry["kind"] == "hashedrekord"
    assert "e.bin" not in json.dumps(entry)  # only the payload digest and the witness key are published
    trusted = [aegis_home["anchor_ml"], aegis_home["anchor_slh"]]
    c = verify_anchor(a, b"evidence bytes", trusted, rekor_keys=[fake.pem], require_rekor=True)
    assert c["verdict"].startswith("ANCHORED") and "Rekor" in c["verdict"], c
    assert c["rekor_integrated_time"] == 1765500000


def test_unpinned_log_or_tampering_fails(aegis_home):
    fake = FakeRekor()
    a = _anchor(fake)
    trusted = [aegis_home["anchor_ml"], aegis_home["anchor_slh"]]
    other = FakeRekor().pem
    assert verify_anchor(a, b"evidence bytes", trusted, rekor_keys=[other])["verdict"] == "FAILED"
    for mutate in (lambda r: r.__setitem__("integrated_time", r["integrated_time"] + 1),
                   lambda r: r["inclusion_proof"].__setitem__("root_hash", "00" * 32),
                   lambda r: r["inclusion_proof"]["hashes"].pop(),
                   lambda r: r.__setitem__("body_b64", base64.b64encode(b'{"kind":"hashedrekord"}').decode())):
        b = copy.deepcopy(a)
        mutate(b["rekor"])
        assert verify_anchor(b, b"evidence bytes", trusted, rekor_keys=[fake.pem])["verdict"] == "FAILED"
    # A log entry copied from another anchor does not bind this payload.
    a2 = _anchor(FakeRekor())
    b = copy.deepcopy(a2)
    b["rekor"] = a["rekor"]
    assert verify_anchor(b, b"evidence bytes", trusted, rekor_keys=[fake.pem])["rekor_body_binds_payload"] is False


def test_require_rekor_fails_when_stripped(aegis_home):
    a = _anchor(FakeRekor())
    del a["rekor"]
    trusted = [aegis_home["anchor_ml"], aegis_home["anchor_slh"]]
    assert verify_anchor(a, b"evidence bytes", trusted)["verdict"].startswith("ANCHORED")
    assert verify_anchor(a, b"evidence bytes", trusted, require_rekor=True)["verdict"] == "FAILED"


def test_bad_log_answer_is_refused():
    fake = FakeRekor()

    def lying(url, entry):
        r = fake(url, entry)
        next(iter(r.values()))["verification"]["inclusionProof"]["rootHash"] = "11" * 32
        return r
    with pytest.raises(rekor.RekorError, match="inclusion"):
        reanchor(b"x", rekor_url="https://rekor.example", rekor_transport=lying)
    with pytest.raises(rekor.RekorError, match="https"):
        rekor.http_transport("http://rekor.example", {})
