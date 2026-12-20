from pqcrypto.sign import ml_dsa_65
from pqcrypto.kem import ml_kem_768


def sign(sk, msg):
    return ml_dsa_65.sign(sk, msg)


def encaps(pk):
    return ml_kem_768.encrypt(pk)
