"""v2 hybrid wire format: neither half of a hybrid signature verifies over the bare payload
(signature-stripping downgrade), plus the weaken-combiner / const-rng mutant operators."""
import importlib.util
import struct
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pqcrypto.sign import ml_dsa_65

from aegis.hybrid_template import HYBRID_SIGNER
from aegis.remediate import mutants, mutants_ts

ROOT = Path(__file__).resolve().parents[1]
DOM = b"AEGIS-HYBRID-2\x00"


def _signer_module(tmp_path):
    p = tmp_path / "hybrid_signer.py"
    p.write_text(HYBRID_SIGNER)
    spec = importlib.util.spec_from_file_location("hybrid_signer_v2", p)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def _halves(sig):
    hdr = b"AEGIS-HYBRID-2"
    assert sig.startswith(hdr)
    (n,) = struct.unpack(">H", sig[len(hdr):len(hdr) + 2])
    return sig[len(hdr) + 2:len(hdr) + 2 + n], sig[len(hdr) + 2 + n:]


def test_template_halves_do_not_verify_over_bare_payload(tmp_path):
    m = _signer_module(tmp_path)
    ed = Ed25519PrivateKey.generate()
    pk, sk = ml_dsa_65.keygen()
    s = m.HybridSigner(ed_key=ed, ml_pk=pk, ml_sk=sk)
    payload = b'{"sub":"alice"}'
    sig = s.sign(payload)
    assert s.verify(payload, sig)
    ed_sig, ml_sig = _halves(sig)
    # A legacy Ed25519 verifier of the bare payload rejects the stripped classical half.
    with pytest.raises(InvalidSignature):
        ed.public_key().verify(ed_sig, payload)
    ed.public_key().verify(ed_sig, DOM + payload)  # bound to the hybrid domain instead
    # Likewise a plain ML-DSA-65 verifier rejects the stripped PQC half.
    with pytest.raises(Exception):
        ml_dsa_65.verify(pk, payload, ml_sig)
    # And a bare classical signature is not accepted as a hybrid.
    assert not s.verify(payload, ed.sign(payload))


def _helper():
    spec = importlib.util.spec_from_file_location("rollout_v2", ROOT / "aegis" / "data" / "aegis_pqc_rollout.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_rollout_helper_stripped_half_is_not_a_classical_signature():
    r = _helper()
    assert r.PREFIX == b"AEGIS-HYBRID-2" and r.DOMAIN == DOM
    ed = Ed25519PrivateKey.generate()
    pk, sk = ml_dsa_65.keygen()

    def vc(sig, p):
        try:
            ed.public_key().verify(sig, p); return True
        except InvalidSignature:
            return False

    def vp(sig, p):
        ml_dsa_65.verify(pk, p, sig); return True

    payload = b"transfer:42"
    hybrid = r.sign("sign-hybrid", payload, ed.sign, lambda p: bytes(ml_dsa_65.sign(sk, p)))
    assert r.verify("sign-hybrid", payload, hybrid, vc, vp)
    (n,) = struct.unpack(">H", hybrid[len(r.PREFIX):len(r.PREFIX) + 2])
    stripped = hybrid[len(r.PREFIX) + 2:len(r.PREFIX) + 2 + n]
    # sign-hybrid still accepts bare classical signatures during rollout; the stripped half is not one.
    assert r.verify("sign-hybrid", payload, ed.sign(payload), vc, vp)
    assert not r.verify("sign-hybrid", payload, stripped, vc, vp)
    assert not r.verify("accept-both", payload, stripped, vc, vp)
    # Classical modes still sign the bare payload (unchanged for legacy verifiers).
    assert vc(r.sign("classical", payload, ed.sign, None), payload)


def _ops(found, op):
    return [(line, desc) for o, line, _new, desc in found if o == op]


def test_weaken_combiner_python():
    src = "def verify(p, s):\n    return verify_classical(s, p) and verify_pqc(s, p)\n"
    found = mutants._python_mutants("x.py", src, {1, 2})
    [(line, _d)] = _ops(found, "weaken-combiner")
    assert line == 2
    new = next(n for o, _l, n, _d in found if o == "weaken-combiner")
    assert "verify_classical(s, p) or verify_pqc(s, p)" in new
    # One verify operand is not a hybrid combiner: no mutant.
    assert not _ops(mutants._python_mutants("x.py", "def f(a, b):\n    return a and verify(b)\n", {1, 2}),
                    "weaken-combiner")


def test_weaken_combiner_on_rollout_helper_is_killed_by_one_corrupted_half():
    """The helper's `verify_classical and verify_pqc` site yields the mutant, and a corrupted-Ed25519 test kills it."""
    src = (ROOT / "aegis" / "data" / "aegis_pqc_rollout.py").read_text()
    found = mutants._python_mutants("aegis_pqc_rollout.py", src, set(range(1, src.count("\n") + 2)))
    news = [n for o, _l, n, _d in found if o == "weaken-combiner"]
    assert len(news) == 1
    ns = {}
    exec(compile(news[0], "mutant", "exec"), ns)
    ed = Ed25519PrivateKey.generate()
    pk, sk = ml_dsa_65.keygen()
    hybrid = ns["sign"]("hybrid-only", b"m", ed.sign, lambda p: bytes(ml_dsa_65.sign(sk, p)))
    bad = bytearray(hybrid); bad[len(ns["PREFIX"]) + 2] ^= 1

    def vc(sig, p):
        try:
            ed.public_key().verify(sig, p); return True
        except InvalidSignature:
            return False

    def vp(sig, p):
        ml_dsa_65.verify(pk, p, sig); return True

    assert ns["verify"]("hybrid-only", b"m", bytes(bad), vc, vp)  # mutant accepts: a test asserting False kills it
    assert not _helper().verify("hybrid-only", b"m", bytes(bad), vc, vp)


def test_const_rng_python():
    src = "import os, secrets\ndef nonce():\n    return os.urandom(12) + secrets.token_bytes()\n"
    found = mutants._python_mutants("x.py", src, {1, 2, 3})
    news = [n for o, _l, n, _d in found if o == "const-rng"]
    assert any("bytes(12) + secrets.token_bytes()" in n for n in news)
    assert any("os.urandom(12) + bytes(32)" in n for n in news)
    # Not added by the patch: untouched.
    assert not _ops(mutants._python_mutants("x.py", src, {1}), "const-rng")


@pytest.mark.skipif(not mutants_ts.available(), reason="tree-sitter grammars not installed")
@pytest.mark.parametrize("lang,src,want", [
    ("go", "package x\nfunc Verify(a, b []byte) bool {\n\treturn verifyEd(a) && mldsaVerify(b)\n}\n",
     "verifyEd(a) || mldsaVerify(b)"),
    ("rust", "fn verify(a: &[u8]) -> bool { ed_verify(a) && ml_verify(a) }\n", "ed_verify(a) || ml_verify(a)"),
])
def test_weaken_combiner_go_rust(lang, src, want):
    found = mutants_ts.mutants(lang, src, set(range(1, 5)))
    news = [n for o, _l, n, _d in found if o == "weaken-combiner"]
    assert len(news) == 1 and want in news[0]
    assert not [o for o, *_ in mutants_ts.mutants(lang, src.replace("ed_verify(a)", "ok").replace("verifyEd(a)", "ok"),
                                                  set(range(1, 5))) if o == "weaken-combiner"]


def test_new_operators_never_displace_original_ones_under_the_cap(tmp_path):
    body = "".join(f"def f_{i}(p, s):\n    return verify_ed(s, p) and verify_ml(s, p) and os.urandom(1)\n"
                   for i in range(mutants.MAX_MUTANTS))
    body += "def verify_last(p, s):\n    return 1\n"
    (tmp_path / "x.py").write_text("import os\n" + body)
    n = body.count("\n") + 1
    diff = "--- /dev/null\n+++ b/x.py\n@@ -0,0 +1,%d @@\n" % n + "".join("+" + l + "\n" for l in ("import os\n" + body).splitlines())
    got = mutants.generate(str(tmp_path), diff)
    kept_ops = {m.operator for m in got}
    assert any(m.operator == "accept-all" and "verify_last" in m.description for m in got)
    assert len([m for m in got if m.operator not in mutants.UNCAPPED_OPS]) == mutants.MAX_MUTANTS
    assert "accept-all" in kept_ops
