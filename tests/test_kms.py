import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__),".."))
from aegis.kms_signer import KMSSigner, KMSTransportFake, kms_status
from aegis.signing import verify_bundle
from aegis.kms_signer import spki_to_raw, raw_to_spki
from aegis.attest import signing_message
def test_kms_fake_roundtrip():
    s=KMSSigner(key_id="test-key-1", transport=KMSTransportFake())
    body={"merkle_root":"ab"*32,"verdict":"SHIP"}
    sig=s.sign_message(signing_message(body))
    assert sig["backend"]=="kms-simulated-transport" and sig["kms_key_id"]=="test-key-1"
    assert sig["kms_signing_algorithm"]=="ML_DSA_SHAKE_256"
    ok,msg=verify_bundle({**body,"signature":sig}, [sig["key_id"]])
    assert ok, msg
def test_spki_roundtrip_and_rejects_garbage():
    pk=bytes(range(256))*7+bytes(160)  # 1952 bytes
    assert spki_to_raw(raw_to_spki(pk))==pk and spki_to_raw(pk)==pk
    try: spki_to_raw(b"\x30\x03\x02\x01\x00"); assert False
    except (ValueError, IndexError): pass
def test_kms_requires_key_id():
    s=KMSSigner(key_id="", transport=KMSTransportFake())
    try: s.sign_message(b"x"); assert False
    except RuntimeError: pass
def test_status_shape():
    st=kms_status(); assert "ready" in st and "note" in st
