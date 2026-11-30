"""AWS KMS signer backend: bundle signing with a KMS-held ML-DSA key, so a
client's attestation key never exists as a file on a laptop.
The transport is injectable: production uses boto3's KMS Sign API with an
ML-DSA key (key id and signing algorithm from the environment, since KMS
algorithm identifiers are set at key creation); tests use a KMS-shaped fake
transport backed by a local key, and the bundle records which transport
actually signed, so a simulated signature is never misrepresented."""
import os, base64
class KMSTransportFake:
    """KMS-shaped test double: same request/response shape as boto3 kms.sign."""
    def __init__(self):
        from pqcrypto.sign import ml_dsa_65
        self._ml=ml_dsa_65; self.pk, self.sk = ml_dsa_65.keygen()
    def sign(self, KeyId, Message, SigningAlgorithm):
        return {"Signature": bytes(self._ml.sign(self.sk, Message)), "KeyId": KeyId, "SigningAlgorithm": SigningAlgorithm}
    def get_public_key(self, KeyId):
        return {"PublicKey": bytes(self.pk), "KeyId": KeyId}
class KMSTransportBoto3:
    def __init__(self):
        import boto3
        self.client=boto3.client("kms")
    def sign(self, KeyId, Message, SigningAlgorithm):
        return self.client.sign(KeyId=KeyId, Message=Message, SigningAlgorithm=SigningAlgorithm, MessageType="RAW")
    def get_public_key(self, KeyId):
        return self.client.get_public_key(KeyId=KeyId)
class KMSSigner:
    def __init__(self, key_id=None, algorithm=None, transport=None):
        self.key_id = key_id or os.environ.get("AEGIS_KMS_KEY_ID","")
        self.algorithm = algorithm or os.environ.get("AEGIS_KMS_ALGORITHM","MLDSA_SHAKE_256")
        self.transport = transport
        self.simulated = isinstance(transport, KMSTransportFake)
    def _t(self):
        if self.transport is None: self.transport = KMSTransportBoto3()
        return self.transport
    def sign_root(self, merkle_root_hex):
        if not self.key_id: raise RuntimeError("AEGIS_KMS_KEY_ID is not set")
        t=self._t()
        r=t.sign(KeyId=self.key_id, Message=merkle_root_hex.encode(), SigningAlgorithm=self.algorithm)
        pk=t.get_public_key(KeyId=self.key_id)["PublicKey"]
        return {"algorithm":"ML-DSA (FIPS 204) via AWS KMS","status":"SIGNED",
                "backend":("kms-simulated-transport" if self.simulated else "aws-kms"),
                "kms_key_id":self.key_id,"kms_signing_algorithm":self.algorithm,
                "public_key_b64":base64.b64encode(bytes(pk)).decode(),
                "signature_b64":base64.b64encode(bytes(r["Signature"])).decode(),
                "signed_payload":merkle_root_hex}
def kms_status():
    s={"backend_requested":os.environ.get("AEGIS_SIGNER","local"),
       "kms_key_id_set":bool(os.environ.get("AEGIS_KMS_KEY_ID"))}
    try:
        import boto3; s["boto3_available"]=True
    except Exception: s["boto3_available"]=False
    s["ready"]= s["backend_requested"]=="kms" and s["kms_key_id_set"] and s["boto3_available"]
    s["note"]="Live KMS signing requires an ML-DSA-capable KMS key and AWS credentials; the signing path is exercised in tests via a KMS-shaped fake transport, and bundles record the backend that actually signed."
    return s
