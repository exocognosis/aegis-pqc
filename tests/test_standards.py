import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__),".."))
from aegis.standards import STANDARDS, select, coverage_line
from aegis.reanchor import reanchor, verify_anchor
from aegis.scanner import scan_path
from aegis.planner import plan
def test_registry_covers_all_three():
    assert set(STANDARDS)=={"FIPS 203","FIPS 204","FIPS 205"}
    assert STANDARDS["FIPS 203"]["algorithm"].startswith("ML-KEM")
    assert STANDARDS["FIPS 204"]["algorithm"].startswith("ML-DSA")
    assert STANDARDS["FIPS 205"]["algorithm"].startswith("SLH-DSA")
    assert select("key-agreement")["algorithm"].startswith("ML-KEM")
    assert select("signature")["algorithm"].startswith("ML-DSA")
    assert select("signature","long-lived")["algorithm"].startswith("SLH-DSA")
    assert "205" in coverage_line()
def test_reanchor_dual_signature(aegis_home):
    ev=b"finalized history checkpoint, block 18273645, classical sig in original record"
    a=reanchor(ev, label="test")
    trusted=[aegis_home["anchor_ml"], aegis_home["anchor_slh"]]
    ok=verify_anchor(a, ev, trusted); assert ok["verdict"].startswith("ANCHORED"), ok
    bad=verify_anchor(a, ev+b"x", trusted); assert bad["verdict"]=="FAILED" and not bad["evidence_hash_matches"]
def test_planner_names_standards():
    pl=plan(scan_path(os.path.join(os.path.dirname(__file__),"..","examples","vuln-sample")))
    assert all("standard" in s and "FIPS" in s["standard"] for s in pl["steps"])
    tnfl=[s for s in pl["steps"] if "TNFL-long-lived" in s.get("risk_axes",[])]
    assert tnfl and any("SLH-DSA" in (s["tnfl_action"] or "") for s in tnfl)
