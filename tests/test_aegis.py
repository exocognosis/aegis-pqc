import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__),".."))
from aegis.scanner import scan_path
from aegis.planner import plan
from aegis.attest import bundle
SAMPLE=os.path.join(os.path.dirname(__file__),"..","examples","vuln-sample")
def test_finds_classical():
    inv=scan_path(SAMPLE); assert inv["finding_count"]>=8, inv
    assert inv["hndl_exposures"]>=2
    assert "Ed25519" in inv["by_algorithm"]
def test_scan_bundle_is_inventory_only():
    inv=scan_path(SAMPLE); pl=plan(inv); b=bundle(inv,pl)
    assert not b["verdict"].startswith("SHIP"), "a scan executes no migration and must never attest SHIP"
    assert b["mutation_gate"] is None and len(b["merkle_root"])==64
    assert b["signature"]["status"]=="SIGNED"
def test_gate_result_drives_verdict():
    inv=scan_path(SAMPLE); pl=plan(inv)
    assert bundle(inv,pl,{"passed":True})["verdict"]=="SHIP"
    assert bundle(inv,pl,{"passed":False})["verdict"].startswith("HOLD")
