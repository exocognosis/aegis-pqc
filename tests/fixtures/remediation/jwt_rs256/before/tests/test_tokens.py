import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from auth.tokens import TokenIssuer, check


def test_issued_token_checks():
    i = TokenIssuer()
    assert check(i.public_key_pem(), i.issue("user:42")) == {"sub": "user:42"}


def test_foreign_or_edited_token_rejected():
    i = TokenIssuer()
    tok = i.issue("user:42")
    assert check(TokenIssuer().public_key_pem(), tok) is None
    assert check(i.public_key_pem(), tok[:-2] + ("AA" if tok[-2:] != "AA" else "BB")) is None
