import os, re, json, hashlib
from . import __version__
from .rules import RULES, LANGUAGES, SKIP_DIRS, TNFL_BASE, TNFL_LONG_LIVED
COMPILED = [(rid, re.compile(pat), alg, cat, sev, hndl, rep, fips) for rid,pat,alg,cat,sev,hndl,rep,fips in RULES]

def scan_path(root):
    findings=[]; files_scanned=0; loc=0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            ext=os.path.splitext(fn)[1].lower()
            if ext not in LANGUAGES: continue
            p=os.path.join(dirpath,fn)
            try: text=open(p,encoding="utf-8",errors="ignore").read()
            except OSError: continue
            files_scanned+=1; lines=text.splitlines(); loc+=len(lines)
            for i,line in enumerate(lines,1):
                if len(line)>2000: continue
                for rid,rx,alg,cat,sev,hndl,rep,fips in COMPILED:
                    if rx.search(line):
                        rel=os.path.relpath(p,root)
                        tnfl=TNFL_BASE.get(rid, False)
                        ctx=(line+" "+rel).lower()
                        long_lived=tnfl and any(k in ctx for k in TNFL_LONG_LIVED)
                        findings.append({"rule":rid,"file":rel,"line":i,
                          "trust_now_forge_later":tnfl,
                          "tnfl_horizon":("long-lived" if long_lived else ("standard" if tnfl else "n/a")),
                          "tnfl_reason":("Signed evidence trusted today becomes forgeable after CRQC; long-lived context means the forgery rewrites history that must still verify past 2035." if long_lived else ("Classical signature: forgeable after CRQC for any verifier still accepting it." if tnfl else "Not an authenticity surface (confidentiality/integrity axis instead).")),
                          "language":LANGUAGES[ext],"algorithm":alg,"category":cat,"severity":sev,
                          "harvest_now_decrypt_later":hndl,"replacement":rep,"standard":fips,
                          "snippet":line.strip()[:160]})
                        break
    try:
        from .ast_scan import ast_pass
        findings.extend(ast_pass(root, findings))
    except Exception:
        pass
    findings.sort(key=lambda f:(-f["severity"],f["file"],f["line"]))
    return {"tool":"aegis-pqc","version":__version__,"root":os.path.abspath(root),
      "files_scanned":files_scanned,"lines_scanned":loc,"finding_count":len(findings),
      "hndl_exposures":sum(1 for f in findings if f["harvest_now_decrypt_later"]),
      "tnfl_exposures":sum(1 for f in findings if f["trust_now_forge_later"]),
      "tnfl_long_lived":sum(1 for f in findings if f.get("tnfl_horizon")=="long-lived"),
      "by_algorithm":{a:sum(1 for f in findings if f["algorithm"]==a) for a in sorted({f["algorithm"] for f in findings})},
      "nist_ir_8547":{"deprecate_quantum_vulnerable_after":"2030","disallow_after":"2035"},
      "findings":findings}
