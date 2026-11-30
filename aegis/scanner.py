import os, re, json, hashlib
from .rules import RULES, LANGUAGES, SKIP_DIRS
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
                        findings.append({"rule":rid,"file":os.path.relpath(p,root),"line":i,
                          "language":LANGUAGES[ext],"algorithm":alg,"category":cat,"severity":sev,
                          "harvest_now_decrypt_later":hndl,"replacement":rep,"standard":fips,
                          "snippet":line.strip()[:160]})
                        break
    findings.sort(key=lambda f:(-f["severity"],f["file"],f["line"]))
    return {"tool":"aegis-pqc","version":"0.1.0","root":os.path.abspath(root),
      "files_scanned":files_scanned,"lines_scanned":loc,"finding_count":len(findings),
      "hndl_exposures":sum(1 for f in findings if f["harvest_now_decrypt_later"]),
      "by_algorithm":{a:sum(1 for f in findings if f["algorithm"]==a) for a in sorted({f["algorithm"] for f in findings})},
      "nist_ir_8547":{"deprecate_quantum_vulnerable_after":"2030","disallow_after":"2035"},
      "findings":findings}
