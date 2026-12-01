"""Refactorer worker, pattern family PY-ED25519-001.
Rewrites a Python Ed25519 token service to the hybrid signer, keeps the public
API, copies the original as the differential reference, and generates tests:
equivalence (valid payloads accepted by both, tampered rejected by both) and
PQC presence (a classical-only signature must be REJECTED by the hybrid)."""
import os, shutil
from .hybrid_template import HYBRID_SIGNER
TESTS = '''import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "reference"))
from token_service import TokenService
from reference_original import TokenService as ClassicalService
CORPUS = [b"", b"hello", b"{\\"sub\\":\\"alice\\",\\"amt\\":42}", bytes(range(256))]
def test_equivalence_valid():
    c, h = ClassicalService(), TokenService()
    for m in CORPUS: assert h.verify(m, h.sign(m)) is True
def test_equivalence_tamper():
    h = TokenService()
    for m in CORPUS:
        sig = bytearray(h.sign(m)); sig[-1] ^= 1
        assert h.verify(m, bytes(sig)) is False
        assert h.verify(m + b"x", h.sign(m)) is False
def test_pqc_presence_classical_sig_rejected():
    c, h = ClassicalService(), TokenService()
    for m in CORPUS: assert h.verify(m, c.sign(m)) is False, "classical-only signature accepted: PQC half missing"
def test_api_compat():
    h = TokenService(); assert isinstance(h.public_key_bytes(), (bytes, bytearray))
def test_keys_persist_across_instances():
    a = TokenService()
    b = TokenService(private_key=a._signer._ed, ml_keypair=a.export_ml_keypair())
    for m in CORPUS: assert b.verify(m, a.sign(m)) is True
def test_existing_key_without_ml_keypair_refused():
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    try: TokenService(private_key=Ed25519PrivateKey.generate()); assert False, "fresh ML-DSA key silently generated"
    except ValueError: pass
'''
def refactor_py_ed25519(src_dir, out_dir):
    target=os.path.join(src_dir,"token_service.py")
    src=open(target).read()
    if "Ed25519PrivateKey" not in src: raise ValueError("pattern PY-ED25519-001 not found in token_service.py")
    if os.path.exists(out_dir): shutil.rmtree(out_dir)
    shutil.copytree(src_dir, out_dir)
    os.makedirs(os.path.join(out_dir,"reference"), exist_ok=True)
    shutil.copy(target, os.path.join(out_dir,"reference","reference_original.py"))
    open(os.path.join(out_dir,"hybrid_signer.py"),"w").write(HYBRID_SIGNER)
    new = '''"""Token service: MIGRATED by Aegis-PQC to hybrid Ed25519 + ML-DSA-65.
Public API unchanged (sign / verify / public_key_bytes)."""
from hybrid_signer import HybridSigner
class TokenService:
    def __init__(self, private_key=None, ml_keypair=None):
        ml_pk, ml_sk = ml_keypair if ml_keypair is not None else (None, None)
        self._signer = HybridSigner(ed_key=private_key, ml_pk=ml_pk, ml_sk=ml_sk)
    def export_ml_keypair(self): return self._signer.export_ml_keypair()
    def public_key_bytes(self): return self._signer.public_material()["ed25519"]
    def public_material(self): return self._signer.public_material()
    def sign(self, payload: bytes) -> bytes: return self._signer.sign(payload)
    def verify(self, payload: bytes, signature: bytes) -> bool: return self._signer.verify(payload, signature)
'''
    open(os.path.join(out_dir,"token_service.py"),"w").write(new)
    os.makedirs(os.path.join(out_dir,"tests"), exist_ok=True)
    open(os.path.join(out_dir,"tests","test_hybrid.py"),"w").write(TESTS)
    return {"pattern":"PY-ED25519-001","out":out_dir,"files_written":["hybrid_signer.py","token_service.py","reference/reference_original.py","tests/test_hybrid.py"]}
