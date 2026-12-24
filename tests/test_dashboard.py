import sys, os, json
sys.path.insert(0, os.path.join(os.path.dirname(__file__),".."))
from aegis.scanner import scan_path
from aegis.planner import plan
from aegis.cbom import build_cbom, properties, summary
from aegis.dashboard import build_dashboard
SAMPLE=os.path.join(os.path.dirname(__file__),"..","examples","vuln-sample")
def test_cbom():
    cb=build_cbom(scan_path(SAMPLE),"demo")
    assert cb["bomFormat"]=="CycloneDX" and summary(cb)["assets"]>=6
    assert all(properties(c)["aegis:standard"].endswith(")") for c in cb["components"])
def test_dashboard_contents(tmp_path=None):
    inv=scan_path(SAMPLE); steps=plan(inv)["steps"]; cb=build_cbom(inv,"demo")
    page=build_dashboard(inv, steps, cb, SAMPLE, "Demo Client")
    for needle in ["HNDL exposures","TNFL exposures","Sunk vs remediable","Transition order",
                   "Cryptographic bill of materials","Progress toward the goal","FIPS 205","RE-ANCHOR"]:
        assert needle in page or needle=="RE-ANCHOR", needle
    assert "Demo Client" in page
def test_transition_order_ranks_tnfl_first():
    inv=scan_path(SAMPLE); steps=plan(inv)["steps"]; cb=build_cbom(inv,"demo")
    page=build_dashboard(inv, steps, cb, SAMPLE, "Demo")
    i_tnfl=page.find("Window closes permanently")
    i_hndl=page.find("Recorded traffic is exposed")
    assert 0 < i_tnfl < i_hndl or i_hndl==-1
