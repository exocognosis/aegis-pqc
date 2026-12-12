import hashlib, json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from tokens.aegis_pqc_rollout import PREFIX, RolloutConfigError
from tokens.service import TokenSigner, TokenVerifier

ML_DSA_65_SIG = 3309
RSA_2048_SIG = 256


def _mode(mp, mode):
    mp.setenv("AEGIS_PQC_SIGNATURE_MODE", mode)


def _signer(tmp_path, name="token_key.pem", bits=2048):
    key = rsa.generate_private_key(public_exponent=65537, key_size=bits)
    path = tmp_path / name
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    return TokenSigner(str(path))


def _pair(tmp_path, mp):
    """A signer and a hybrid signature, plus its classical signature, made before any mode change matters."""
    s = _signer(tmp_path)
    _mode(mp, "accept-both")
    classical = s.sign(b"user:42")
    _mode(mp, "sign-hybrid")
    hybrid = s.sign(b"user:42")
    return s, classical, hybrid


def test_signature_kind_per_mode(tmp_path, monkeypatch):
    s = _signer(tmp_path)
    for mode, hybrid in (("classical", False), ("accept-both", False), ("sign-hybrid", True), ("hybrid-only", True)):
        _mode(monkeypatch, mode)
        sig = s.sign(b"m")
        assert sig.startswith(PREFIX) is hybrid
        assert len(sig) == (len(PREFIX) + 2 + RSA_2048_SIG + ML_DSA_65_SIG if hybrid else RSA_2048_SIG)


def test_accept_both_verifies_both_kinds_with_the_key(tmp_path, monkeypatch):
    s, classical, hybrid = _pair(tmp_path, monkeypatch)
    _mode(monkeypatch, "accept-both")
    v = TokenVerifier(s.public_key_bytes(), s.pqc_public_key_bytes())
    assert v.verify(b"user:42", classical) and v.verify(b"user:42", hybrid)
    assert not v.verify(b"user:43", classical) and not v.verify(b"user:43", hybrid)


def test_accept_both_without_a_key_keeps_classical_only(tmp_path, monkeypatch):
    s, classical, hybrid = _pair(tmp_path, monkeypatch)
    _mode(monkeypatch, "accept-both")
    v = TokenVerifier(s.public_key_bytes())
    assert v.verify(b"user:42", classical) is True and v.verify(b"user:42", hybrid) is False


def test_classical_mode_rejects_hybrid(tmp_path, monkeypatch):
    s, classical, hybrid = _pair(tmp_path, monkeypatch)
    _mode(monkeypatch, "classical")
    v = TokenVerifier(s.public_key_bytes(), s.pqc_public_key_bytes())
    assert v.verify(b"user:42", classical) is True and v.verify(b"user:42", hybrid) is False


@pytest.mark.parametrize("mode", ["sign-hybrid", "hybrid-only"])
def test_hybrid_modes_need_the_key(tmp_path, monkeypatch, mode):
    s, classical, hybrid = _pair(tmp_path, monkeypatch)
    _mode(monkeypatch, mode)
    with pytest.raises(RolloutConfigError):
        TokenVerifier(s.public_key_bytes()).verify(b"user:42", hybrid)


def test_hybrid_only_refuses_classical(tmp_path, monkeypatch):
    s, classical, hybrid = _pair(tmp_path, monkeypatch)
    v = TokenVerifier(s.public_key_bytes(), s.pqc_public_key_bytes())
    _mode(monkeypatch, "sign-hybrid")
    assert v.verify(b"user:42", classical) is True and v.verify(b"user:42", hybrid) is True
    _mode(monkeypatch, "hybrid-only")
    assert v.verify(b"user:42", classical) is False and v.verify(b"user:42", hybrid) is True


def test_both_halves_of_a_hybrid_signature_are_checked(tmp_path, monkeypatch):
    s, classical, hybrid = _pair(tmp_path, monkeypatch)
    _mode(monkeypatch, "hybrid-only")
    v = TokenVerifier(s.public_key_bytes(), s.pqc_public_key_bytes())
    ml_bad = bytearray(hybrid); ml_bad[-1] ^= 1
    rsa_bad = bytearray(hybrid); rsa_bad[len(PREFIX) + 2] ^= 1
    assert not v.verify(b"user:42", bytes(ml_bad)) and not v.verify(b"user:42", bytes(rsa_bad))
    other = _signer(tmp_path, "other.pem")
    assert not TokenVerifier(s.public_key_bytes(), other.pqc_public_key_bytes()).verify(b"user:42", hybrid)


def test_peer_key_file_is_keyed_by_spki_sha256(tmp_path, monkeypatch):
    s, classical, hybrid = _pair(tmp_path, monkeypatch)
    peers = tmp_path / "peers.json"
    peers.write_text(json.dumps({hashlib.sha256(s.public_key_bytes()).hexdigest(): s.pqc_public_key_bytes().hex()}))
    monkeypatch.setenv("AEGIS_PQC_PEER_KEYS", str(peers))
    _mode(monkeypatch, "hybrid-only")
    v = TokenVerifier(s.public_key_bytes())
    assert v.verify(b"user:42", hybrid) is True and v.verify(b"user:42", classical) is False


def test_ml_key_is_persisted_beside_the_pem_key(tmp_path, monkeypatch):
    s, classical, hybrid = _pair(tmp_path, monkeypatch)
    restarted = TokenSigner(str(tmp_path / "token_key.pem"))
    assert restarted.pqc_public_key_bytes() == s.pqc_public_key_bytes()
    _mode(monkeypatch, "hybrid-only")
    v = TokenVerifier(s.public_key_bytes(), s.pqc_public_key_bytes())
    assert v.verify(b"user:1", restarted.sign(b"user:1")) is True


def test_malformed_ml_key_file_is_an_error(tmp_path, monkeypatch):
    s = _signer(tmp_path)
    bad = tmp_path / "token_key.pem.mldsa65"
    bad.write_bytes(b"\0" * 100)
    _mode(monkeypatch, "sign-hybrid")
    with pytest.raises(ValueError):
        s.sign(b"m")
    with pytest.raises(ValueError):
        TokenSigner(str(tmp_path / "token_key.pem")).pqc_public_key_bytes()


def test_modulus_not_a_multiple_of_8_bits(tmp_path, monkeypatch):
    s = _signer(tmp_path, "odd.pem", bits=2052)
    v = TokenVerifier(s.public_key_bytes(), s.pqc_public_key_bytes())
    _mode(monkeypatch, "sign-hybrid")
    sig = s.sign(b"user:42")
    _mode(monkeypatch, "hybrid-only")
    assert v.verify(b"user:42", sig) is True and v.verify(b"user:43", sig) is False
