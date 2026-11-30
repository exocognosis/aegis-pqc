import sys, os, json
sys.path.insert(0, os.path.join(os.path.dirname(__file__),".."))
from aegis.mapper import map_dependencies
from aegis.scanner import scan_path
def test_mapper_ranks():
    inv=scan_path(os.path.join(os.path.dirname(__file__),"..","examples","vuln-sample"))
    m=map_dependencies(inv); assert m["modules"] and m["migration_order"]
    assert m["modules"][0]["blast_radius_score"]>=m["modules"][-1]["blast_radius_score"]
