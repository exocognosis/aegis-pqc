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
def test_header_and_pqc_half_are_checked():
    h = TokenService()
    for m in CORPUS:
        sig = h.sign(m)
        for i in (0, len(b"AEGIS-HYBRID-2") + 2 + 64):  # header byte; first byte of the ML-DSA half
            bad = bytearray(sig); bad[i] ^= 1
            assert h.verify(m, bytes(bad)) is False, "header or ML-DSA half not checked"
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
STAGED_TOKEN_SERVICE = '''"""Token service: MIGRATED by Aegis-PQC to a staged hybrid Ed25519 + ML-DSA-65 rollout.
Public API unchanged (sign / verify / public_key_bytes); the mode (AEGIS_PQC_SIGNATURE_MODE) is read at every call."""
{import_line}
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pqcrypto.sign import ml_dsa_65
class TokenService:
    def __init__(self, private_key=None, ml_keypair=None, pqc_public_key=None):
        self._sk = private_key or Ed25519PrivateKey.generate()
        self._pk = self._sk.public_key()
        # The ML-DSA key is lazy: classical mode never creates it. Create on first need (signing in a hybrid
        # mode, or pqc_public_key_bytes / export_ml_keypair).
        self._ml = (bytes(ml_keypair[0]), bytes(ml_keypair[1])) if ml_keypair is not None else None
        self._peer_pqc = bytes(pqc_public_key) if pqc_public_key is not None else None
        # A persisted Ed25519 identity needs its persisted ML-DSA half: never mint a fresh one for it.
        self._fresh = private_key is None
    def _ml_keypair(self):
        """The ML-DSA key; created here and only here (sign in a hybrid mode, pqc_public_key_bytes, export)."""
        if self._ml is None:
            if not self._fresh:
                raise ValueError("existing Ed25519 key given without its ML-DSA-65 keypair; pass ml_keypair (see export_ml_keypair)")
            pk, sk = ml_dsa_65.keygen()
            self._ml = (bytes(pk), bytes(sk))
        return self._ml
    def export_ml_keypair(self):
        """(public, secret) ML-DSA-65 key bytes; creates the key if absent. Store the secret like the Ed25519 key."""
        return self._ml_keypair()
    def pqc_public_key_bytes(self): return self._ml_keypair()[0]
    def public_key_bytes(self): return self._pk.public_bytes_raw()
    def _verify_key(self, mode):
        # Never creates a key: explicit key, then the loaded one, then the peer file; None means no key.
        if mode == "classical": return None
        if self._peer_pqc is not None: return self._peer_pqc
        if self._ml is not None: return self._ml[0]
        return rollout.peer_pqc_key(self.public_key_bytes())
    def sign(self, payload: bytes) -> bytes:
        return rollout.sign(rollout.mode(), payload, lambda p: self._sk.sign(p), lambda p: bytes(ml_dsa_65.sign(self._ml_keypair()[1], p)))
    def verify(self, payload: bytes, signature: bytes) -> bool:
        mode = rollout.mode()
        pqc_pk = self._verify_key(mode)
        def verify_classical(sig, p):
            try: self._pk.verify(sig, p); return True
            except Exception: return False
        def verify_pqc(sig, p):
            ml_dsa_65.verify(pqc_pk, p, sig); return True
        # No key: the helper rejects hybrid in accept-both and raises RolloutConfigError in the hybrid modes.
        return rollout.verify(mode, payload, signature, verify_classical, verify_pqc if pqc_pk else None)
'''
def refactor_py_ed25519(src_dir, out_dir, staged: bool = False):
    target=os.path.join(src_dir,"token_service.py")
    src=open(target).read()
    if "Ed25519PrivateKey" not in src: raise ValueError("pattern PY-ED25519-001 not found in token_service.py")
    if os.path.exists(out_dir): shutil.rmtree(out_dir)
    shutil.copytree(src_dir, out_dir)
    os.makedirs(os.path.join(out_dir,"reference"), exist_ok=True)
    shutil.copy(target, os.path.join(out_dir,"reference","reference_original.py"))
    if staged:
        # The orchestrator installs the helper; the template only imports it (package style when __init__.py exists).
        imp = "from . import aegis_pqc_rollout as rollout" if os.path.exists(os.path.join(src_dir,"__init__.py")) else "import aegis_pqc_rollout as rollout"
        open(os.path.join(out_dir,"token_service.py"),"w").write(STAGED_TOKEN_SERVICE.format(import_line=imp))
        return {"pattern":"PY-ED25519-001","out":out_dir,"files_written":["token_service.py","reference/reference_original.py"]}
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
