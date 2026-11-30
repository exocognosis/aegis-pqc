import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__),".."))
from aegis.scanner import scan_path
from aegis.planner import plan
SAMPLE=os.path.join(os.path.dirname(__file__),"..","examples","vuln-sample")
def test_tnfl_flags():
    inv=scan_path(SAMPLE)
    assert inv["tnfl_exposures"]>=5, inv["tnfl_exposures"]
    assert inv["tnfl_long_lived"]>=1
    kex=[f for f in inv["findings"] if f["algorithm"]=="X25519/ECDH"]
    assert kex and all(not f["trust_now_forge_later"] for f in kex), "key agreement is HNDL, not TNFL"
    ed=[f for f in inv["findings"] if f["algorithm"]=="Ed25519"]
    assert ed and all(f["trust_now_forge_later"] for f in ed)
def test_tnfl_planner_action():
    pl=plan(scan_path(SAMPLE))
    tnfl=[s for s in pl["steps"] if "TNFL-long-lived" in s.get("risk_axes",[])]
    assert tnfl and all(s["tnfl_action"] and "RE-ANCHOR" in s["tnfl_action"] for s in tnfl)
    assert all(s["priority"].startswith("P0") for s in tnfl)
