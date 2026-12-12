import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
from token_service import TokenService
MODES = ("classical", "accept-both", "sign-hybrid", "hybrid-only")
PAYLOADS = [b"", b"hello", bytes(range(256))]
def _svc(monkeypatch, mode="accept-both", svc=None):
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", mode)
    return svc or TokenService()
def _classical_sig(svc, p):
    return svc._sk.sign(p)
def _hybrid_sig(monkeypatch, svc, p):
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "sign-hybrid")
    return svc.sign(p)
@pytest.mark.parametrize("mode", MODES)
def test_round_trip_in_each_mode(monkeypatch, mode):
    s = _svc(monkeypatch, mode)
    for p in PAYLOADS:
        assert s.verify(p, s.sign(p)) is True
        assert s.verify(p + b"x", s.sign(p)) is False
def test_signature_kind_per_mode(monkeypatch):
    s = _svc(monkeypatch)
    for mode, hybrid in (("classical", False), ("accept-both", False), ("sign-hybrid", True), ("hybrid-only", True)):
        monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", mode)
        assert s.sign(b"m").startswith(b"AEGIS-HYBRID-2") is hybrid
        assert (len(s.sign(b"m")) == 64) is (not hybrid)
@pytest.mark.parametrize("mode", ("accept-both", "sign-hybrid"))
def test_accepts_both_kinds(monkeypatch, mode):
    s = _svc(monkeypatch)
    c, h = _classical_sig(s, b"m"), _hybrid_sig(monkeypatch, s, b"m")
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", mode)
    assert s.verify(b"m", c) is True and s.verify(b"m", h) is True
def test_hybrid_only_rejects_classical_accepts_hybrid(monkeypatch):
    s = _svc(monkeypatch)
    c, h = _classical_sig(s, b"m"), _hybrid_sig(monkeypatch, s, b"m")
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "hybrid-only")
    assert s.verify(b"m", c) is False and s.verify(b"m", h) is True
def test_classical_mode_rejects_hybrid_accepts_classical(monkeypatch):
    s = _svc(monkeypatch)
    c, h = _classical_sig(s, b"m"), _hybrid_sig(monkeypatch, s, b"m")
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "classical")
    assert s.verify(b"m", h) is False and s.verify(b"m", c) is True
@pytest.mark.parametrize("mode", ("accept-both", "sign-hybrid", "hybrid-only"))
def test_tampered_halves_rejected(monkeypatch, mode):
    s = _svc(monkeypatch)
    h = bytearray(_hybrid_sig(monkeypatch, s, b"m"))
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", mode)
    pqc = bytearray(h); pqc[-1] ^= 1
    ed = bytearray(h); ed[len(b"AEGIS-HYBRID-2") + 2] ^= 1
    assert s.verify(b"m", bytes(pqc)) is False and s.verify(b"m", bytes(ed)) is False
    assert s.verify(b"m", bytes(h)) is True
def test_hybrid_from_another_key_rejected(monkeypatch):
    a, b = _svc(monkeypatch), TokenService()
    a.pqc_public_key_bytes()
    h = _hybrid_sig(monkeypatch, b, b"m")
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "accept-both")
    assert a.verify(b"m", h) is False
def test_lazy_key(monkeypatch):
    s = _svc(monkeypatch, "classical")
    s.sign(b"m"); s.verify(b"m", s.sign(b"m"))
    assert s._ml is None
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "accept-both")
    s.sign(b"m"); s.verify(b"m", b"x" * 64)
    assert s._ml is None
    assert len(s.pqc_public_key_bytes()) > 1000 and s._ml is not None
def test_peer_verifier_with_explicit_key(monkeypatch):
    signer = _svc(monkeypatch, "sign-hybrid")
    h = signer.sign(b"m")
    v = TokenService(private_key=signer._sk, pqc_public_key=signer.pqc_public_key_bytes())
    for mode in ("accept-both", "sign-hybrid", "hybrid-only"):
        monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", mode)
        assert v.verify(b"m", h) is True
    assert v._ml is None
def test_hybrid_only_verifier_without_key_is_loud_and_mints_nothing(monkeypatch):
    from aegis_pqc_rollout import RolloutConfigError
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    for mode in ("sign-hybrid", "hybrid-only"):
        s = _svc(monkeypatch, mode, TokenService(private_key=Ed25519PrivateKey.generate()))
        with pytest.raises(RolloutConfigError): s.verify(b"m", b"x" * 64)
        with pytest.raises(ValueError): s.sign(b"m")
        assert s._ml is None
    f = _svc(monkeypatch, "hybrid-only", TokenService())
    with pytest.raises(RolloutConfigError): f.verify(b"m", b"x" * 64)
    assert f._ml is None
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "accept-both")
    assert f.verify(b"m", b"x" * 64) is False and f._ml is None
def test_existing_key_with_ml_keypair_signs(monkeypatch):
    a = _svc(monkeypatch, "sign-hybrid"); a.sign(b"m")
    b = TokenService(private_key=a._sk, ml_keypair=a.export_ml_keypair())
    assert a.verify(b"m", b.sign(b"m")) is True
def test_peer_file_verifies_peer_hybrid(monkeypatch, tmp_path):
    import json
    from aegis_pqc_rollout import RolloutConfigError
    signer = _svc(monkeypatch, "sign-hybrid")
    h = signer.sign(b"m")
    v = TokenService(private_key=signer._sk)
    f = tmp_path / "peers.json"
    f.write_text(json.dumps({signer.public_key_bytes().hex(): signer.pqc_public_key_bytes().hex()}))
    monkeypatch.setenv("AEGIS_PQC_PEER_KEYS", str(f))
    for mode in ("accept-both", "sign-hybrid", "hybrid-only"):
        monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", mode)
        assert v.verify(b"m", h) is True
    assert v._ml is None
    monkeypatch.delenv("AEGIS_PQC_PEER_KEYS")
    with pytest.raises(RolloutConfigError): v.verify(b"m", h)
def test_invalid_mode_fails_closed(monkeypatch):
    s = _svc(monkeypatch)
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "bogus")
    with pytest.raises(ValueError): s.sign(b"m")
    with pytest.raises(ValueError): s.verify(b"m", b"x")
def test_public_key_bytes_unchanged(monkeypatch):
    s = _svc(monkeypatch)
    assert len(s.public_key_bytes()) == 32
def test_classical_mode_reads_no_pqc_key(monkeypatch):
    import aegis_pqc_rollout
    calls = []
    monkeypatch.setattr(aegis_pqc_rollout, "peer_pqc_key", lambda pk: calls.append(pk))
    s = _svc(monkeypatch)
    h = _hybrid_sig(monkeypatch, TokenService(), b"m")
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "classical")
    assert s.verify(b"m", s.sign(b"m")) is True and s.verify(b"m", h) is False
    assert calls == [] and s._ml is None
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "accept-both")
    assert s.verify(b"m", s.sign(b"m")) is True and len(calls) == 1
