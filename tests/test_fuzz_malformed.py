"""Malformed-input stage of the fuzz harness: hostile blobs must be rejected cleanly."""
import os

from aegis.fuzz import _hdr_len, _malformed, fuzz_tree
from aegis.refactor import refactor_py_ed25519
from aegis.refactor_kex import refactor_py_x25519

ROOT = os.path.join(os.path.dirname(__file__), "..", "examples")


def test_migrated_signer_rejects_malformed_signatures(tmp_path):
    out = str(tmp_path / "signer")
    refactor_py_ed25519(os.path.join(ROOT, "py-token-service"), out)
    mode, stats, _ = fuzz_tree(out, cases=20, seed=7)
    assert mode == "signer" and stats["passed"], stats["failures"][:3]
    assert stats["malformed_rejected"] >= 20 * 8


def test_migrated_kex_rejects_malformed_transcripts(tmp_path):
    out = str(tmp_path / "kex")
    refactor_py_x25519(os.path.join(ROOT, "py-key-exchange"), out)
    mode, stats, _ = fuzz_tree(out, cases=10, seed=7)
    assert mode == "kex" and stats["passed"], stats["failures"][:3]
    assert stats["malformed_rejected"] >= 10 * 6


def test_a_verifier_that_raises_on_short_input_is_reported(tmp_path):
    out = str(tmp_path / "signer")
    refactor_py_ed25519(os.path.join(ROOT, "py-token-service"), out)
    ts = os.path.join(out, "token_service.py")
    src = open(ts).read()
    # Break the API contract: verify raises instead of returning False on a short signature.
    src = src.replace("bool: return self._signer.verify(payload, signature)",
                      "bool:\n        if len(signature) < 100: raise IndexError('short')\n"
                      "        return self._signer.verify(payload, signature)", 1)
    assert "IndexError('short')" in src
    open(ts, "w").write(src)
    _, stats, _ = fuzz_tree(out, cases=5, seed=7)
    assert not stats["passed"]
    assert any(f["kind"] == "verify_raised" and f["error"] == "IndexError" for f in stats["failures"])


def test_malformed_variants_cover_boundaries():
    import random
    sig = b"AEGIS-HYBRID-1" + (64).to_bytes(2, "big") + bytes(64) + bytes(3309)
    kinds = [k for k, _ in _malformed(random.Random(1), sig, _hdr_len(sig))]
    lens = {len(b) for k, b in _malformed(random.Random(1), sig, _hdr_len(sig)) if k == "truncated"}
    assert {"truncated", "oversized", "random", "length_field"} <= set(kinds)
    assert {0, 14, 16, 80, len(sig) - 1} <= lens | {0}
