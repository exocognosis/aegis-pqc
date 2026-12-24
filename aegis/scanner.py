import io, os, re, json, hashlib, stat
from . import __version__, noncode, policy_profile, suppress
from .context import attach_call_context
from .findings import CONFIDENCE_THRESHOLD, annotate, call_arg_mask, classify, pqc_present, ranked
from .rules import RULES, LANGUAGES, SKIP_DIRS, TNFL_BASE, TNFL_LONG_LIVED
from .ts_detect import LANG_OF_EXT, MAX_BYTES
from .unscanned import KNOWN_SOURCE_EXT, Unscanned, looks_like_source
META = {r[0]: r for r in RULES}
COMPILED = [(rid, re.compile(pat), alg, cat, sev, hndl, rep, fips) for rid,pat,alg,cat,sev,hndl,rep,fips in RULES]

def _masked(line, row, keep):
    """The line with every character whose class is not in `keep` replaced by a space (columns preserved)."""
    return "".join(ch if (i >= len(row) or row[i] in keep) else " " for i, ch in enumerate(line))


def _winning_rule(line, row, args=frozenset()):
    """One line-pass finding per line (the binding pass may add other rules on it). The rule is chosen from code first, so a comment or string on the same line cannot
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


def _read_text(path):
    """(text, unexamined) from one read. The text is what `open(path, encoding="utf-8", errors="ignore")` gives;
    unexamined is True for a UTF-16 byte order mark or NUL bytes, which the patterns cannot see through."""
    with open(path,"rb") as fh: data=fh.read()
    text=io.TextIOWrapper(io.BytesIO(data), encoding="utf-8", errors="ignore").read()
    return text, data.startswith((b"\xff\xfe", b"\xfe\xff")) or b"\x00" in data


def _is_pipe_or_device(path):
    """True for something that is there but is not a regular file: opening a named pipe blocks. A path that cannot
    be looked up is left to the read, which counts it."""
    try: return not stat.S_ISREG(os.stat(path).st_mode)
    except OSError: return False


def scan_path(root, suppressions=None, baseline=None, policy=policy_profile.DEFAULT):
    """suppressions: a suppression file path (default: <root>/.aegis/suppressions.json if present).
    baseline: a previous inventory or baseline file whose findings are accepted known findings.
    policy: compliance profile (aegis/policy_profile.py). Off the default the inventory gains a `policy` block that
    lists post-quantum parameter sets the profile rejects; the default inventory is unchanged."""
    policy_profile.check(policy)
    findings=[]; files_scanned=0; loc=0; cache={}; noncode_found=[]; skipped=Unscanned()
    for dirpath, dirnames, filenames in os.walk(root, onerror=skipped.note_folder):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            ext=os.path.splitext(fn)[1].lower(); p=os.path.join(dirpath,fn)
            if _is_pipe_or_device(p): continue
            if ext not in LANGUAGES:
                kind=noncode.candidate(fn)
                if kind:
                    try:
                        if os.path.getsize(p) > 1_000_000: skipped.note(fn); continue
                        text,unexamined=_read_text(p)
                    except OSError: skipped.note(fn); continue
                    files_scanned+=1; loc+=text.count("\n")+1
                    if unexamined: skipped.note(fn)
                    noncode_found.extend(noncode.scan_file(os.path.relpath(p,root), text, kind, META))
                elif ext in KNOWN_SOURCE_EXT or (not ext and looks_like_source(p)):
                    skipped.note(fn)
                continue
            try: text,unexamined=_read_text(p)
            except OSError: skipped.note(fn); continue
            files_scanned+=1; lines=text.splitlines(); loc+=len(lines)
            # Over the parser's size limit, a line the pattern pass skips is read by nothing.
            if unexamined or (ext in LANG_OF_EXT and len(text)>MAX_BYTES and any(len(x)>2000 for x in lines)):
                skipped.note(fn)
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
    # Binding pass (Go, Rust, TS/JS, Java, C/C++, C#; Python via ast): import-bound API calls and types on lines
    # without a finding, plus other rules a call resolves on lines with one (multi_rule). Existing IDs never change.
    from .ts_detect import ts_pass
    extra_ts, ts_status=ts_pass(root, cache, findings, META, LANGUAGES)
    findings.extend(extra_ts)
    # Stable IDs + evidence (aegis/findings.py): annotation only, detection above is unchanged.
    annotate(root, findings, {rid: rx for rid, rx, *_ in COMPILED}, cache=cache)
    # Non-code findings (manifests, TLS config, PEM), annotated after code so manifests can be corroborated.
    # Lines the C/C++/C# binding pass newly claims do not hide an embedded PEM the scanner reported before.
    from .ts_detect import LATE_LANGUAGES
    taken={(f["file"], f["line"]) for f in findings
           if not (f.get("parser") == "tree-sitter" and f.get("language") in LATE_LANGUAGES)}
    for rel,(text,_cls) in cache.items():
        noncode_found.extend(noncode.embedded_pem(rel, text, LANGUAGES.get(os.path.splitext(rel)[1].lower(), ""), META, taken))
    findings.extend(noncode_found)
    noncode.annotate_non_code(findings)
    from .kex_usage import reclassify
    reclassify(findings, cache)  # Ed25519/ECDSA-curve code that only does ECDH is HNDL, not TNFL
    attach_call_context(findings, cache)  # containing function + same-file / same-module callers (confirmed only)
    sup_path=suppressions or (os.path.join(root, suppress.DEFAULT_FILE) if os.path.isfile(os.path.join(root, suppress.DEFAULT_FILE)) else None)
    sup_rec=suppress.apply_suppressions(findings, suppress.load(sup_path) if sup_path else None,
                                        _source_label(sup_path, root))
    base_rec=suppress.apply_baseline(findings, suppress.load_baseline(baseline) if baseline else None,
                                     _source_label(baseline, root))
    findings.sort(key=lambda f:(-f["severity"],f["file"],f["line"]))
    # Exposure counts and the algorithm breakdown rank, so they count only ranked findings (confirmed, not tests);
    # finding_count is the whole inventory.
    rk=ranked(findings); confirmed=sum(1 for f in findings if f["confidence"]>=CONFIDENCE_THRESHOLD)
    # "root" is "." on purpose: the inventory is hashed into the signed bundle, so it must not record the local
    # directory the scan ran in (usernames, internal folder names). Callers that need the real path already have it.
    pol={}
    if policy!=policy_profile.DEFAULT:
        pol={"policy":policy_profile.evaluate(policy_profile.usage(cache), policy)}
        for f in findings: f["replacement"]=policy_profile.render(f["replacement"], policy)
    return {"tool":"aegis-pqc","version":__version__,"root":".",**pol,
      "files_scanned":files_scanned,"files_not_scanned":skipped.block(),"lines_scanned":loc,"finding_count":len(findings),
      "confirmed_count":confirmed,"needs_review_count":len(findings)-confirmed,"ranked_count":len(rk),
      "confidence_threshold":CONFIDENCE_THRESHOLD,"ast_pass":ast_status,"tree_sitter_pass":ts_status,
      "suppressions":sup_rec,"baseline":base_rec,
      "hndl_exposures":sum(1 for f in rk if f["harvest_now_decrypt_later"]),
      "tnfl_exposures":sum(1 for f in rk if f["trust_now_forge_later"]),
      "tnfl_long_lived":sum(1 for f in rk if f.get("tnfl_horizon")=="long-lived"),
      "by_algorithm":{a:sum(1 for f in rk if f["algorithm"]==a) for a in sorted({f["algorithm"] for f in rk})},
      "pqc_present":pqc_present(cache),
      "nist_ir_8547":{"deprecate_quantum_vulnerable_after":"2030","disallow_after":"2035"},
      "findings":findings}


def _source_label(path, root):
    """How the inventory names a suppression or baseline file: tree-relative when it is inside the scanned tree,
    else its file name alone, never an absolute local path (the inventory is signed)."""
    if not path:
        return None
    full, top = os.path.realpath(path), os.path.realpath(root)
    if os.path.commonpath([full, top]) == top:
        return os.path.relpath(full, top).replace(os.sep, "/")
    return os.path.basename(full)


def scan_confirmed(root):
    """Scanner entry point for `aegis bench-scanner --scanner aegis.scanner:scan_confirmed`: confirmed findings only."""
    inv=scan_path(root)
    return dict(inv, findings=[f for f in inv["findings"] if f["confidence"]>=CONFIDENCE_THRESHOLD])
