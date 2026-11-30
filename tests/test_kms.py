import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__),".."))
from aegis.kms_signer import KMSSigner, KMSTransportFake, kms_status
from aegis.signing import verify_bundle
def test_kms_fake_roundtrip():
    s=KMSSigner(key_id="test-key-1", transport=KMSTransportFake())
    sig=s.sign_root("ab"*32)
    assert sig["backend"]=="kms-simulated-transport" and sig["kms_key_id"]=="test-key-1"
    ok,msg=verify_bundle({"merkle_root":"ab"*32,"signature":sig})
    assert ok, msg
def test_kms_requires_key_id():
    s=KMSSigner(key_id="", transport=KMSTransportFake())
    try: s.sign_root("ab"*32); assert False
    except RuntimeError: pass
def test_status_shape():
    st=kms_status(); assert "ready" in st and "note" in st
