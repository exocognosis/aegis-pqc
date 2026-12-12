import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from tokens.service import TokenSigner, TokenVerifier

# A token signed by a known RSA-2048 key (RSA-PSS, MGF1-SHA-256, maximum salt, SHA-256): its public key (DER
# SubjectPublicKeyInfo) and signature. Tokens already issued must keep verifying.
KNOWN_PUBLIC_KEY = bytes.fromhex(
    "30820122300d06092a864886f70d01010105000382010f003082010a0282010100ac2b06f44cd2b82b86ebe348dbb449a7a6"
    "09a771fc3cfa883fc1e4ca481dc3516f57aaee0b98dce4b0c56833768304d9f9433e625c44c0177e2fa67b4e3944e52cfea3"
    "c09dfff91d848d037e1827d15502d6f07e8a79a6122adc1588f1b03dd8be34a7b787347912a36c119c784742598c5267b300"
    "80941e35cdf48b9c326195f37c02bebc9999957324dbe8e931d8c08ed7c60e76ddaf7d889aef3f86dba0d2351c07fecfcfa3"
    "745da3910dfbaccfda636a8f3d8a32ee4b0cc8b6392280987f10086cb25157399fc003f51876e37eca1462210e440887eca3"
    "4fee728509a18c4853981a1cf8496d8ebc90fafa604b92b10a1617dff6c49b65f99515ed835ce70203010001")
KNOWN_TOKEN = b"token:v1"
KNOWN_SIGNATURE = bytes.fromhex(
    "580f5e1702fae16e49e36cf5635ebfdd2db2889c55bea9cad49826009156cdc1de40bf48c490ce68c327640b92a66b487890"
    "d08f4267cd842966f759d1dc7539fe5ec90078bd1051a5b739540fa5f94d6bfa497d50e268e3cbd7ac3f1e0f5ed1bcc948e3"
    "ba3bb02dc706e1ee445b3a61a96e6dee1f4f571e6471b96a2992679f4b83e5900f79225f847d6407379bc032579cdc084aca"
    "08fd1ce5048c1b683cff8daf9cff8c53f9038c533fce77eb4ed051e43851e2412f5df8fb12158a8833b31cdacfc8d5f41957"
    "8b0b6a9129899308d6d9ffba058fc257d50bc53f35a1bd0b897739afaea381bca2e46bb0ce41c0ea5af2d952406334b0593e"
    "14ae3a87d0a8")


def _signer(tmp_path, name="token_key.pem"):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    path = tmp_path / name
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                       serialization.NoEncryption()))
    return TokenSigner(str(path))


def test_known_token_still_verifies():
    v = TokenVerifier(KNOWN_PUBLIC_KEY)
    assert v.verify(KNOWN_TOKEN, KNOWN_SIGNATURE)
    assert not v.verify(b"token:v2", KNOWN_SIGNATURE)
    bad = bytearray(KNOWN_SIGNATURE); bad[0] ^= 1
    assert not v.verify(KNOWN_TOKEN, bytes(bad))


def test_issued_tokens_verify(tmp_path):
    s = _signer(tmp_path)
    v = TokenVerifier(s.public_key_bytes())
    for t in (b"", b"user:42", bytes(range(256))):
        sig = s.sign(t)
        assert len(sig) == 256 and v.verify(t, sig)


def test_edited_or_foreign_tokens_rejected(tmp_path):
    s = _signer(tmp_path)
    v = TokenVerifier(s.public_key_bytes())
    sig = s.sign(b"user:42")
    assert not v.verify(b"user:43", sig)
    assert not v.verify(b"user:42", _signer(tmp_path, "other.pem").sign(b"user:42"))
    assert not v.verify(b"user:42", sig[:-1])
