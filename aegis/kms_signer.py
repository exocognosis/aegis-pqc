"""AWS KMS signer backend: bundle signing with a KMS-held ML-DSA-65 key
(KeySpec ML_DSA_65, SigningAlgorithm ML_DSA_SHAKE_256), so a client's
attestation key never exists as a file on a laptop.

The transport is injectable: production uses boto3's KMS Sign API; tests use a
KMS-shaped fake that, like real KMS, returns the public key as DER
SubjectPublicKeyInfo. Bundles record which transport actually signed, so a
simulated signature is never misrepresented. The signed message is a short
domain-separated digest (well under the 4096-byte RAW limit)."""
import os, base64
from .attest import fingerprint

ML_DSA_65_OID = bytes.fromhex("0609608648016503040312")  # 2.16.840.1.101.3.4.3.18
ML_DSA_65_PK_LEN = 1952


def _der_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _tlv(tag, body):
    return bytes([tag]) + _der_len(len(body)) + body


def raw_to_spki(pk: bytes) -> bytes:
    return _tlv(0x30, _tlv(0x30, ML_DSA_65_OID) + _tlv(0x03, b"\x00" + pk))


def _read_tlv(buf, i):
    tag = buf[i]; i += 1
    n = buf[i]; i += 1
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(buf[i:i + k], "big"); i += k
    return tag, buf[i:i + n], i + n


def spki_to_raw(der: bytes) -> bytes:
    """Accept raw ML-DSA-65 key bytes or DER SubjectPublicKeyInfo; return raw."""
    der = bytes(der)
    if len(der) == ML_DSA_65_PK_LEN:
        return der
    tag, spki, _ = _read_tlv(der, 0)
    if tag != 0x30:
        raise ValueError("public key is not DER SubjectPublicKeyInfo")
    tag, alg, j = _read_tlv(spki, 0)
    if tag != 0x30 or not alg.startswith(ML_DSA_65_OID):
        raise ValueError("SPKI algorithm is not ML-DSA-65")
    tag, bits, _ = _read_tlv(spki, j)
    if tag != 0x03 or bits[:1] != b"\x00" or len(bits) - 1 != ML_DSA_65_PK_LEN:
        raise ValueError("malformed ML-DSA-65 SPKI bit string")
    return bits[1:]


class KMSTransportFake:
    """KMS-shaped test double: same request/response shape as boto3 kms.sign."""
    def __init__(self):
        from pqcrypto.sign import ml_dsa_65
        self._ml = ml_dsa_65; self.pk, self.sk = ml_dsa_65.keygen()

    def sign(self, KeyId, Message, SigningAlgorithm, MessageType="RAW"):
        return {"Signature": bytes(self._ml.sign(self.sk, Message)), "KeyId": KeyId, "SigningAlgorithm": SigningAlgorithm}

    def get_public_key(self, KeyId):
        return {"PublicKey": raw_to_spki(bytes(self.pk)), "KeyId": KeyId}


class KMSTransportBoto3:
    def __init__(self):
        import boto3
        self.client = boto3.client("kms")

    def sign(self, KeyId, Message, SigningAlgorithm, MessageType="RAW"):
        return self.client.sign(KeyId=KeyId, Message=Message, SigningAlgorithm=SigningAlgorithm, MessageType=MessageType)

    def get_public_key(self, KeyId):
        return self.client.get_public_key(KeyId=KeyId)


class KMSSigner:
    def __init__(self, key_id=None, algorithm=None, transport=None):
        self.key_id = key_id or os.environ.get("AEGIS_KMS_KEY_ID", "")
        self.algorithm = algorithm or os.environ.get("AEGIS_KMS_ALGORITHM", "ML_DSA_SHAKE_256")
        self.transport = transport
        self.simulated = isinstance(transport, KMSTransportFake)

    def _t(self):
        if self.transport is None:
            self.transport = KMSTransportBoto3()
        return self.transport

    def sign_message(self, message: bytes):
        if not self.key_id:
            raise RuntimeError("AEGIS_KMS_KEY_ID is not set")
        if len(message) > 4096:
            raise ValueError("KMS RAW messages are limited to 4096 bytes")
        t = self._t()
        r = t.sign(KeyId=self.key_id, Message=message, SigningAlgorithm=self.algorithm, MessageType="RAW")
        pk = spki_to_raw(t.get_public_key(KeyId=self.key_id)["PublicKey"])
        return {"algorithm": "ML-DSA-65 (FIPS 204) via AWS KMS", "status": "SIGNED",
                "backend": ("kms-simulated-transport" if self.simulated else "aws-kms"),
                "kms_key_id": self.key_id, "kms_signing_algorithm": self.algorithm,
                "key_id": fingerprint(pk), "public_key_b64": base64.b64encode(pk).decode(),
                "signature_b64": base64.b64encode(bytes(r["Signature"])).decode(),
                "signed_message": "AEGIS-BUNDLE-v1 || hex(SHA3-256(canonical_json(bundle - signature)))"}


def kms_status():
    s = {"backend_requested": os.environ.get("AEGIS_SIGNER", "local"),
         "kms_key_id_set": bool(os.environ.get("AEGIS_KMS_KEY_ID"))}
    try:
        import boto3  # noqa: F401
        s["boto3_available"] = True
    except Exception:
        s["boto3_available"] = False
    s["ready"] = s["backend_requested"] == "kms" and s["kms_key_id_set"] and s["boto3_available"]
    s["note"] = ("Live KMS signing requires an ML_DSA_65 KMS key and AWS credentials; the signing path is "
                 "exercised in tests via a KMS-shaped fake transport, and bundles record the backend that actually signed.")
    return s
