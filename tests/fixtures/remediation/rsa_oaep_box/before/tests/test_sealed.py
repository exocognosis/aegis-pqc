import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
from box.sealed import Recipient, seal


def test_roundtrip():
    r = Recipient()
    for secret in (b"", b"api-key-123", bytes(range(100))):
        assert r.open(seal(r.public_key_bytes(), secret)) == secret


def test_wrong_recipient_cannot_open():
    with pytest.raises(ValueError):
        Recipient().open(seal(Recipient().public_key_bytes(), b"api-key-123"))
