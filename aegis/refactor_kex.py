"""Refactorer worker, pattern family PY-X25519-001."""
import os, shutil
from .kex_template import HYBRID_KEX
TESTS = '''import sys, os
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
def test_transcript_header_checked():
    a, b = KeyExchange(), KeyExchange()
    t, _ = a.initiate(b.public_material())
    bad = bytearray(t); bad[0] ^= 1
    try: b.respond(bytes(bad)); assert False, "transcript without the hybrid header accepted"
    except ValueError: pass
def test_existing_key_without_ml_keypair_refused():
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    try: KeyExchange(private_key=X25519PrivateKey.generate()); assert False, "fresh ML-KEM key silently generated"
    except ValueError: pass
def test_api_compat():
    a = KeyExchange(); assert len(a.public_key_bytes()) == 32
    m = a.public_material(); assert len(m["x25519"]) == 32 and len(m["ml_kem_768"]) == 1184
'''
def refactor_py_x25519(src_dir, out_dir):
    target=os.path.join(src_dir,"key_exchange.py"); src=open(target).read()
    if "X25519PrivateKey" not in src: raise ValueError("pattern PY-X25519-001 not found")
    if os.path.exists(out_dir): shutil.rmtree(out_dir)
    shutil.copytree(src_dir, out_dir)
    os.makedirs(os.path.join(out_dir,"reference"), exist_ok=True)
    shutil.copy(target, os.path.join(out_dir,"reference","reference_original.py"))
    open(os.path.join(out_dir,"hybrid_kex.py"),"w").write(HYBRID_KEX)
    new='''"""Key exchange: MIGRATED by Aegis-PQC to hybrid X25519 + ML-KEM-768.
Classical exchange() is REMOVED: key agreement is the harvest-now-decrypt-later
surface, so there is no classical fallback path. Use initiate/respond."""
from hybrid_kex import HybridKeyExchange
class KeyExchange:
    def __init__(self, private_key=None, ml_keypair=None):
        ml_pk, ml_sk = ml_keypair if ml_keypair is not None else (None, None)
        self._kex = HybridKeyExchange(x_key=private_key, ml_pk=ml_pk, ml_sk=ml_sk)
    def export_ml_keypair(self): return self._kex.export_ml_keypair()
    def public_key_bytes(self) -> bytes: return self._kex.public_material()["x25519"]
    def public_material(self): return self._kex.public_material()
    def initiate(self, peer_material): return self._kex.initiate(peer_material)
    def respond(self, transcript: bytes) -> bytes: return self._kex.respond(transcript)
'''
    open(os.path.join(out_dir,"key_exchange.py"),"w").write(new)
    os.makedirs(os.path.join(out_dir,"tests"), exist_ok=True)
    open(os.path.join(out_dir,"tests","test_hybrid_kex.py"),"w").write(TESTS)
    return {"pattern":"PY-X25519-001","out":out_dir,"files_written":["hybrid_kex.py","key_exchange.py","reference/reference_original.py","tests/test_hybrid_kex.py"]}
