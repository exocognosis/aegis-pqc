"""Hidden acceptance tests (never shown to the model). Public API only, plus the staged rollout contract:
AEGIS_PQC_SIGNATURE_MODE, AEGIS_PQC_PEER_KEYS (keyed by SHA-256 of the DER SubjectPublicKeyInfo) and the signer's
pqc_public_key_bytes(). Legacy* is the pre-migration code, so each side must work against the other's old version."""
import hashlib, json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from tokens.service import TokenSigner, TokenVerifier

_PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)


def _key_file(tmp_path, name="key.pem"):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    path = tmp_path / name
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    return key, str(path)


def _legacy_verify(public_der, token, sig):
    try:
        serialization.load_der_public_key(public_der).verify(sig, token, _PSS, hashes.SHA256())
        return True
    except InvalidSignature:
        return False


def test_a_unpatched_signer_patched_verifier_at_default(tmp_path):
    key, path = _key_file(tmp_path)
    der = TokenSigner(path).public_key_bytes()
    v = TokenVerifier(der)
    sig = key.sign(b"user:42", _PSS, hashes.SHA256())
    assert v.verify(b"user:42", sig) and not v.verify(b"user:43", sig)


def test_b_patched_signer_unpatched_verifier_at_default(tmp_path):
    s = TokenSigner(_key_file(tmp_path)[1])
    sig = s.sign(b"user:42")
    assert _legacy_verify(s.public_key_bytes(), b"user:42", sig)
    assert not _legacy_verify(s.public_key_bytes(), b"user:43", sig)


def test_c_advance_modes_in_the_documented_order(tmp_path, monkeypatch):
    s = TokenSigner(_key_file(tmp_path)[1])
    v = TokenVerifier(s.public_key_bytes())
    in_flight = s.sign(b"user:1")
    assert len(in_flight) == 256 and v.verify(b"user:1", in_flight)
    peers = tmp_path / "peers.json"
    peers.write_text(json.dumps({hashlib.sha256(s.public_key_bytes()).hexdigest(): s.pqc_public_key_bytes().hex()}))
    monkeypatch.setenv("AEGIS_PQC_PEER_KEYS", str(peers))
    assert v.verify(b"user:1", in_flight)
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "sign-hybrid")
    hybrid = s.sign(b"user:2")
    assert len(hybrid) > 256 + 3309
    for mode in ("accept-both", "sign-hybrid"):
        monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", mode)
        assert v.verify(b"user:2", hybrid) and v.verify(b"user:1", in_flight)
        assert not v.verify(b"user:3", hybrid)
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "hybrid-only")
    assert v.verify(b"user:2", hybrid) and v.verify(b"user:4", s.sign(b"user:4"))
    assert not v.verify(b"user:1", in_flight)
    t = bytearray(hybrid); t[-1] ^= 1
    assert not v.verify(b"user:2", bytes(t))


def test_restart_keeps_the_ml_dsa_key(tmp_path, monkeypatch):
    _, path = _key_file(tmp_path)
    first = TokenSigner(path).pqc_public_key_bytes()
    assert TokenSigner(path).pqc_public_key_bytes() == first
