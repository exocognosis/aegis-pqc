import hashlib, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from attest.digests import DigestSigner, verify_digest


def test_digest_signature_verifies():
    s = DigestSigner()
    d = hashlib.sha256(b"artifact-1.0.tar.gz contents").digest()
    assert verify_digest(s.public_key(), d, s.sign_digest(d))


def test_other_digest_or_key_rejected():
    s = DigestSigner()
    d = hashlib.sha256(b"a").digest()
    sig = s.sign_digest(d)
    assert not verify_digest(s.public_key(), hashlib.sha256(b"b").digest(), sig)
    assert not verify_digest(DigestSigner().public_key(), d, sig)
