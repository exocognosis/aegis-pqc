from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

def sign(k, m):
    return k.sign(m)
