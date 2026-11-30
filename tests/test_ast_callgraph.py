import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__),".."))
from aegis.scanner import scan_path
from aegis.callgraph import build_callgraph
BASE=os.path.join(os.path.dirname(__file__),"..")
def test_ast_no_comment_false_positive(tmp_path):
    d=str(tmp_path)
    open(os.path.join(d,"a.py"),"w").write("# hashlib.md5 is mentioned in a comment\nx = 'ed25519.SigningKey in a string'\nprint(x)\n")
    inv=scan_path(d)
    ast_hits=[f for f in inv["findings"] if f.get("source")=="ast"]
    assert ast_hits==[], ast_hits
def test_ast_detects_real_call(tmp_path):
    from aegis.ast_scan import scan_python_file
    d=str(tmp_path); fp=os.path.join(d,"b.py")
    open(fp,"w").write("import hashlib as hl\ndef weak(x):\n    return hl.md5(x).hexdigest()\n")
    hits=scan_python_file(fp,"b.py")
    assert hits and hits[0]["algorithm"]=="SHA-1/MD5" and hits[0]["source"]=="ast"
    inv=scan_path(d)  # dedupe: regex and AST must not double-count the same call
    assert sum(1 for f in inv["findings"] if f["algorithm"]=="SHA-1/MD5")==1
def test_sample_counts_unchanged():
    inv=scan_path(os.path.join(BASE,"examples","vuln-sample"))
    assert inv["finding_count"]==16 and inv["hndl_exposures"]==9 and inv["tnfl_exposures"]==12
def test_callgraph_hotspots():
    svc=os.path.join(BASE,"examples","py-token-service")
    inv=scan_path(svc); cg=build_callgraph(svc, inv["findings"])
    assert cg["nodes"]>=2 and any("Ed25519" in h["crypto_algorithms"] for h in cg["hotspots"])
