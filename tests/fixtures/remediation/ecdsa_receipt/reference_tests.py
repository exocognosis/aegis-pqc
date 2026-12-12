import hashlib, json, os, struct, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from receipts.aegis_pqc_rollout import PREFIX, RolloutConfigError
from receipts.service import ReceiptSigner, ReceiptVerifier

ML_DSA_65_SIG = 3309
P256_DER_MAX = 72  # DER ECDSA P-256 signatures are variable length: compare verify results, not bytes


def _mode(mp, mode):
    mp.setenv("AEGIS_PQC_SIGNATURE_MODE", mode)


def _signer(tmp_path, name="receipt_key.pem"):
    key = ec.generate_private_key(ec.SECP256R1())
    path = tmp_path / name
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    return ReceiptSigner(str(path))


def _pair(tmp_path, mp):
    """A signer and a hybrid signature, plus its classical signature, made before any mode change matters."""
    s = _signer(tmp_path)
    _mode(mp, "accept-both")
    classical = s.sign(b"order:42")
    _mode(mp, "sign-hybrid")
    hybrid = s.sign(b"order:42")
    return s, classical, hybrid


def test_signature_kind_per_mode(tmp_path, monkeypatch):
    s = _signer(tmp_path)
    for mode, hybrid in (("classical", False), ("accept-both", False), ("sign-hybrid", True), ("hybrid-only", True)):
        _mode(monkeypatch, mode)
        sig = s.sign(b"m")
        assert sig.startswith(PREFIX) is hybrid
        if hybrid:
            (n,) = struct.unpack(">H", sig[len(PREFIX):len(PREFIX) + 2])
            assert 8 <= n <= P256_DER_MAX and len(sig) == len(PREFIX) + 2 + n + ML_DSA_65_SIG
        else:
            assert 8 <= len(sig) <= P256_DER_MAX


def test_accept_both_verifies_both_kinds_with_the_key(tmp_path, monkeypatch):
    s, classical, hybrid = _pair(tmp_path, monkeypatch)
    _mode(monkeypatch, "accept-both")
    v = ReceiptVerifier(s.public_key_bytes(), s.pqc_public_key_bytes())
    assert v.verify(b"order:42", classical) and v.verify(b"order:42", hybrid)
    assert not v.verify(b"order:43", classical) and not v.verify(b"order:43", hybrid)


def test_accept_both_without_a_key_keeps_classical_only(tmp_path, monkeypatch):
    s, classical, hybrid = _pair(tmp_path, monkeypatch)
    _mode(monkeypatch, "accept-both")
    v = ReceiptVerifier(s.public_key_bytes())
    assert v.verify(b"order:42", classical) is True and v.verify(b"order:42", hybrid) is False


def test_classical_mode_rejects_hybrid(tmp_path, monkeypatch):
    s, classical, hybrid = _pair(tmp_path, monkeypatch)
    _mode(monkeypatch, "classical")
    v = ReceiptVerifier(s.public_key_bytes(), s.pqc_public_key_bytes())
    assert v.verify(b"order:42", classical) is True and v.verify(b"order:42", hybrid) is False


@pytest.mark.parametrize("mode", ["sign-hybrid", "hybrid-only"])
def test_hybrid_modes_need_the_key(tmp_path, monkeypatch, mode):
    s, classical, hybrid = _pair(tmp_path, monkeypatch)
    _mode(monkeypatch, mode)
    with pytest.raises(RolloutConfigError):
        ReceiptVerifier(s.public_key_bytes()).verify(b"order:42", hybrid)


def test_hybrid_only_refuses_classical(tmp_path, monkeypatch):
    s, classical, hybrid = _pair(tmp_path, monkeypatch)
    v = ReceiptVerifier(s.public_key_bytes(), s.pqc_public_key_bytes())
    _mode(monkeypatch, "sign-hybrid")
    assert v.verify(b"order:42", classical) is True and v.verify(b"order:42", hybrid) is True
    _mode(monkeypatch, "hybrid-only")
    assert v.verify(b"order:42", classical) is False and v.verify(b"order:42", hybrid) is True


def test_both_halves_of_a_hybrid_signature_are_checked(tmp_path, monkeypatch):
    s, classical, hybrid = _pair(tmp_path, monkeypatch)
    _mode(monkeypatch, "hybrid-only")
    v = ReceiptVerifier(s.public_key_bytes(), s.pqc_public_key_bytes())
    ml_bad = bytearray(hybrid); ml_bad[-1] ^= 1
    (n,) = struct.unpack(">H", hybrid[len(PREFIX):len(PREFIX) + 2])
    ec_bad = bytearray(hybrid); ec_bad[len(PREFIX) + 2 + n - 1] ^= 1  # last byte of the ECDSA half
    assert not v.verify(b"order:42", bytes(ml_bad)) and not v.verify(b"order:42", bytes(ec_bad))
    other = _signer(tmp_path, "other.pem")
    assert not ReceiptVerifier(s.public_key_bytes(), other.pqc_public_key_bytes()).verify(b"order:42", hybrid)


def test_peer_key_file_is_keyed_by_spki_sha256(tmp_path, monkeypatch):
    s, classical, hybrid = _pair(tmp_path, monkeypatch)
    peers = tmp_path / "peers.json"
    peers.write_text(json.dumps({hashlib.sha256(s.public_key_bytes()).hexdigest(): s.pqc_public_key_bytes().hex()}))
    monkeypatch.setenv("AEGIS_PQC_PEER_KEYS", str(peers))
    _mode(monkeypatch, "hybrid-only")
    v = ReceiptVerifier(s.public_key_bytes())
    assert v.verify(b"order:42", hybrid) is True and v.verify(b"order:42", classical) is False


def test_ml_key_is_persisted_beside_the_pem_key(tmp_path, monkeypatch):
    s, classical, hybrid = _pair(tmp_path, monkeypatch)
    restarted = ReceiptSigner(str(tmp_path / "receipt_key.pem"))
    assert restarted.pqc_public_key_bytes() == s.pqc_public_key_bytes()
    _mode(monkeypatch, "hybrid-only")
    v = ReceiptVerifier(s.public_key_bytes(), s.pqc_public_key_bytes())
    assert v.verify(b"order:1", restarted.sign(b"order:1")) is True


def test_malformed_ml_key_file_is_an_error(tmp_path, monkeypatch):
    s = _signer(tmp_path)
    bad = tmp_path / "receipt_key.pem.mldsa65"
    bad.write_bytes(b"\0" * 100)
    _mode(monkeypatch, "sign-hybrid")
    with pytest.raises(ValueError):
        s.sign(b"m")
    with pytest.raises(ValueError):
        ReceiptSigner(str(tmp_path / "receipt_key.pem")).pqc_public_key_bytes()
