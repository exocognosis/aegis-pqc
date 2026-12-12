"""Session tokens: RS256 JSON Web Tokens issued with PyJWT and verified by other services and an API gateway
outside this repository. The RSA key pair is generated at start-up."""
import jwt
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


class TokenIssuer:
    def __init__(self):
        self._sk = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def public_key_pem(self) -> bytes:
        return self._sk.public_key().public_bytes(serialization.Encoding.PEM,
                                                  serialization.PublicFormat.SubjectPublicKeyInfo)

    def issue(self, subject: str) -> str:
        return jwt.encode({"sub": subject}, self._sk, algorithm="RS256")


def check(public_key_pem: bytes, token: str) -> dict | None:
    try:
        return jwt.decode(token, serialization.load_pem_public_key(public_key_pem), algorithms=["RS256"])
    except jwt.InvalidTokenError:
        return None
