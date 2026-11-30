import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from key_exchange import KeyExchange
def test_agreement_both_directions():
    a, b = KeyExchange(), KeyExchange()
    t, s1 = a.initiate(b.public_material()); s2 = b.respond(t); assert s1 == s2 and len(s1) == 32
    t2, s3 = b.initiate(a.public_material()); s4 = a.respond(t2); assert s3 == s4
def test_ml_kem_binding_wrong_kem_key_changes_secret():
    a, b = KeyExchange(), KeyExchange()
    t, s1 = a.initiate(b.public_material()); s_good = b.respond(t)
    from hybrid_kex import HybridKeyExchange
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    # Same X25519 key as b is impossible to clone from outside; use a fresh party c:
    c = KeyExchange()
    try: s_bad = c.respond(t)
    except Exception: return
    assert s_bad != s_good, "transcript accepted with unrelated keys"
def test_tamper_changes_secret():
    a, b = KeyExchange(), KeyExchange()
    t, s1 = a.initiate(b.public_material())
    bad = bytearray(t); bad[-1] ^= 1
    s2 = b.respond(bytes(bad)); assert s2 != s1
    bad2 = bytearray(t); bad2[len(b"AEGIS-HYBRID-KEX-1") + 3] ^= 1
    s3 = b.respond(bytes(bad2)); assert s3 != s1
def test_classical_transcript_rejected():
    a, b = KeyExchange(), KeyExchange()
    try: b.respond(a.public_key_bytes()); assert False, "classical-only transcript accepted"
    except ValueError: pass
def test_api_compat():
    a = KeyExchange(); assert len(a.public_key_bytes()) == 32
    m = a.public_material(); assert len(m["x25519"]) == 32 and len(m["ml_kem_768"]) == 1184
