import os, re, json, hashlib
from . import __version__, suppress
from .findings import CONFIDENCE_THRESHOLD, annotate, call_arg_mask, classify, ranked
from .rules import RULES, LANGUAGES, SKIP_DIRS, TNFL_BASE, TNFL_LONG_LIVED
COMPILED = [(rid, re.compile(pat), alg, cat, sev, hndl, rep, fips) for rid,pat,alg,cat,sev,hndl,rep,fips in RULES]

def _masked(line, row, keep):
    """The line with every character whose class is not in `keep` replaced by a space (columns preserved)."""
    return "".join(ch if (i >= len(row) or row[i] in keep) else " " for i, ch in enumerate(line))


def _winning_rule(line, row, args=frozenset()):
    """One finding per line. The rule is chosen from code first, so a comment or string on the same line cannot
    claim it: tier 1 code characters only, tier 2 code and string characters (Go import paths, JWT alg values),
    tier 3 the raw line (comments). Lines of files that cannot be lexed use the raw line."""
    if row is None:
        tiers = [line]
    else:  # tier 1 also keeps string literals passed to calls (algorithm selectors)
        code = "".join(ch if (i >= len(row) or row[i] == "c" or i in args) else " " for i, ch in enumerate(line))
        tiers = [code, _masked(line, row, "cs"), line]
    for text in tiers:
        for r in COMPILED:
            if r[1].search(text):
                return r
    return None


def scan_path(root, suppressions=None, baseline=None):
    """suppressions: a suppression file path (default: <root>/.aegis/suppressions.json if present).
    baseline: a previous inventory or baseline file whose findings are accepted known findings."""
    findings=[]; files_scanned=0; loc=0; cache={}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            ext=os.path.splitext(fn)[1].lower()
            if ext not in LANGUAGES: continue
            p=os.path.join(dirpath,fn)
            try: text=open(p,encoding="utf-8",errors="ignore").read()
            except OSError: continue
            files_scanned+=1; lines=text.splitlines(); loc+=len(lines)
            rel=os.path.relpath(p,root)
            cls=classify(text, LANGUAGES[ext]); cache[rel]=(text, cls)
            argmask=call_arg_mask(lines, cls) if cls is not None else None
            for i,line in enumerate(lines,1):
                if len(line)>2000: continue
                hit=_winning_rule(line, cls[i-1] if cls is not None and i-1 < len(cls) else None,
                                  argmask[i-1] if argmask is not None and i-1 < len(argmask) else frozenset())
                if hit is None: continue
                rid,rx,alg,cat,sev,hndl,rep,fips=hit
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
    # The AST pass is part of detection: its status is reported, never swallowed.
    try:
        from .ast_scan import ast_pass
        extra=ast_pass(root, findings)
        ast_status={"status":"ok","languages":["Python"],"findings":len(extra)}
        findings.extend(extra)
    except Exception as e:  # recorded in the inventory and printed by the CLI
        ast_status={"status":"error","languages":["Python"],"findings":0,"error":f"{type(e).__name__}: {e}"[:300]}
    # Stable IDs + evidence (aegis/findings.py): annotation only, detection above is unchanged.
    annotate(root, findings, {rid: rx for rid, rx, *_ in COMPILED}, cache=cache)
    sup_path=suppressions or (os.path.join(root, suppress.DEFAULT_FILE) if os.path.isfile(os.path.join(root, suppress.DEFAULT_FILE)) else None)
    sup_rec=suppress.apply_suppressions(findings, suppress.load(sup_path) if sup_path else None,
                                        (os.path.relpath(sup_path, root) if sup_path and not suppressions else sup_path))
    base_rec=suppress.apply_baseline(findings, suppress.load_baseline(baseline) if baseline else None, baseline)
    findings.sort(key=lambda f:(-f["severity"],f["file"],f["line"]))
    # Exposure counts and the algorithm breakdown rank, so they count only ranked findings (confirmed, not tests);
    # finding_count is the whole inventory.
    rk=ranked(findings); confirmed=sum(1 for f in findings if f["confidence"]>=CONFIDENCE_THRESHOLD)
    return {"tool":"aegis-pqc","version":__version__,"root":os.path.abspath(root),
      "files_scanned":files_scanned,"lines_scanned":loc,"finding_count":len(findings),
      "confirmed_count":confirmed,"needs_review_count":len(findings)-confirmed,"ranked_count":len(rk),
      "confidence_threshold":CONFIDENCE_THRESHOLD,"ast_pass":ast_status,
      "suppressions":sup_rec,"baseline":base_rec,
      "hndl_exposures":sum(1 for f in rk if f["harvest_now_decrypt_later"]),
      "tnfl_exposures":sum(1 for f in rk if f["trust_now_forge_later"]),
      "tnfl_long_lived":sum(1 for f in rk if f.get("tnfl_horizon")=="long-lived"),
      "by_algorithm":{a:sum(1 for f in rk if f["algorithm"]==a) for a in sorted({f["algorithm"] for f in rk})},
      "nist_ir_8547":{"deprecate_quantum_vulnerable_after":"2030","disallow_after":"2035"},
      "findings":findings}


def scan_confirmed(root):
    """Scanner entry point for `aegis bench-scanner --scanner aegis.scanner:scan_confirmed`: confirmed findings only."""
    inv=scan_path(root)
    return dict(inv, findings=[f for f in inv["findings"] if f["confidence"]>=CONFIDENCE_THRESHOLD])
