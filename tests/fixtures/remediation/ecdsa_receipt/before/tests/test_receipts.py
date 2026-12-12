import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from receipts.service import ReceiptSigner, ReceiptVerifier

# ECDSA signatures are randomised: these tests compare verification results, never signature bytes.


def _signer(tmp_path, name="receipt_key.pem"):
    key = ec.generate_private_key(ec.SECP256R1())
    path = tmp_path / name
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    return ReceiptSigner(str(path))


def test_issued_receipts_verify(tmp_path):
    s = _signer(tmp_path)
    v = ReceiptVerifier(s.public_key_bytes())
    for r in (b"", b"order:42;total:9.99", bytes(range(256))):
        assert v.verify(r, s.sign(r))


def test_edited_or_foreign_receipts_rejected(tmp_path):
    s = _signer(tmp_path)
    v = ReceiptVerifier(s.public_key_bytes())
    sig = s.sign(b"order:42;total:9.99")
    assert not v.verify(b"order:42;total:0.99", sig)
    assert not v.verify(b"order:42;total:9.99", _signer(tmp_path, "other.pem").sign(b"order:42;total:9.99"))
    assert not v.verify(b"order:42;total:9.99", sig[:-1])
