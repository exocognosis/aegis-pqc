import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "reference"))
from token_service import TokenService
from reference_original import TokenService as ClassicalService
CORPUS = [b"", b"hello", b"{\"sub\":\"alice\",\"amt\":42}", bytes(range(256))]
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
