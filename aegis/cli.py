import json
import os
import re
import sys

from .attest import bundle
from .planner import plan
from .scanner import scan_path
from . import unscanned


# Subcommands: one line each, kept in alphabetical order so parallel PRs that add a command touch different lines.
# A value is either the name of a function in this module or "package.module:function" (imported on first use).
# Every handler receives the arguments after the subcommand name. `scan` (the default) is handled in main().
COMMANDS = {
    "bench": "_bench_cmd",
    "bench-scanner": "aegis.scanner_bench:main",
    "cbom": "_cbom_cmd",
    "dashboard": "_dashboard_cmd",
    "export-dsse": "_export_dsse_cmd",
    "fleet": "aegis.fleet.cli:main",
    "fuzz": "fuzz_cmd",
    "keygen": "keygen_cmd",
    "kms-check": "_kms_check_cmd",
    "map": "_map_cmd",
    "mcp": "aegis.mcp_server:main",
    "migrate": "migrate_cmd",
    "migrate-go": "migrate_go_cmd",
    "migrate-kex": "migrate_kex_cmd",
    "migrate-rs": "migrate_rs_cmd",
    "plan": "_plan_cmd",
    "preflight": "preflight_cmd",
    "qualify": "qualify_cmd",
    "reanchor": "reanchor_cmd",
    "reanchor-artifact": "aegis.reanchor_artifact:cli_main",
    "remediate": "remediate_cmd",
    "sandbox": "_sandbox_cmd",
    "setup": "setup_cmd",
    "sign-pae": "_sign_pae_cmd",
    "supervisor": "aegis.supervisor:main",
    "tls-budget": "aegis.tls_budget:cli_main",
    "tls-config": "aegis.tls_config:cli_main",
    "tls-hybrid": "aegis.remediate.tls_run:cli_main",
    "verify-bundle": "_verify_bundle_cmd",
    "verify-dsse": "_verify_dsse_cmd",
    "verify-run": "_verify_run_cmd",
}


def _resolve(target):
    if ":" in target:
        import importlib
        mod, fn = target.split(":", 1)
        return getattr(importlib.import_module(mod), fn)
    return globals()[target]


def main(argv=None):
    argv=argv or sys.argv[1:]
    if argv and argv[0] in COMMANDS:
        return _resolve(COMMANDS[argv[0]])(argv[1:])
    if not argv or argv[0] not in ("scan",):
        print("Usage:\n  python -m aegis scan <repo> [--out dir] [--suppressions FILE] [--baseline FILE] [--write-baseline FILE] [--mode-equivalence] [--policy nist-default|cnsa-2.0]\n  python -m aegis plan <repo> [--policy nist-default|cnsa-2.0] [--out FILE]\n  python -m aegis cbom <repo> [--policy nist-default|cnsa-2.0] [--out FILE] [--name NAME]\n  python -m aegis migrate <py-ed25519-service> [out-dir]\n  python -m aegis migrate-rs <rs-ed25519-service> [out-dir]\n  python -m aegis keygen [bundle|anchor|operator|all|--show]\n  python -m aegis setup <repo>   (bundle key if none, sandbox image for the repo; run once)\n  python -m aegis remediate <repo> --out <dir> [--provider NAME (docs/INFERENCE.md) [--base-url URL] [--api-key-env VAR]] [--agent-loop [--tool-mode native|json] [--max-turns N] [--max-tool-calls N] [--token-ceiling N]] [--agent-transcript FILE] [--scope FILE] [--scope-override REASON] [--answers DIR] [--no-tls] [--tls-driver CRATE=FILE] [--tls-features CRATE=NAME]\n  python -m aegis supervisor <repo> --out <dir> [--once | --interval S] [--max-attempts N] [--dry-run] [-- <remediate options>]\n  python -m aegis preflight <repo> --out <dir> [--sandbox/--image/dependency options]\n  python -m aegis tls-hybrid <repo> --out <dir> (--package CRATE | --go-package ./PATH) [--project DIR] [--driver FILE] [--features NAME]   (one crate; `remediate` runs this step itself; docs/TLS-HYBRID.md)\n  python -m aegis qualify --out <dir> [--fixtures DIR] [--repo PATH] [provider options]\n  python -m aegis verify-bundle <attestation-bundle.json> --trust <fingerprint> [--max-baseline-failures N]\n  python -m aegis reanchor <file> [--tsa URL] | reanchor verify <anchor.json> <file> --trust <ml-fp> --trust <slh-fp> [--tsa-trust <sha256>] [--anchored-not-after <ISO-8601>] [--require-tsa]")
        return 2
    root=argv[1] if len(argv)>1 else "."
    out="reports"
    if "--out" in argv: out=argv[argv.index("--out")+1]
    os.makedirs(out,exist_ok=True)
    opt=lambda k: argv[argv.index(k)+1] if k in argv else None
    policy=_policy_opt(argv)
    if policy is None: return 2
    inv=scan_path(root, suppressions=opt("--suppressions"), baseline=opt("--baseline"), policy=policy)
    me=None
    if "--mode-equivalence" in argv:
        from . import mode_equivalence
        me=mode_equivalence.evaluate(root)
    pl=plan(inv, mode_equivalence=me); b=_inventory_bundle(inv,pl,policy)
    if opt("--write-baseline"):
        from .suppress import baseline_document
        open(opt("--write-baseline"),"w").write(json.dumps(baseline_document(inv),indent=2)+"\n")
    for e in inv["suppressions"]["expired"]:
        print(f"NOTE: expired suppression not applied ({e.get('id') or e.get('path')}, expired {e['expires']}): {e['reason']}", file=sys.stderr)
    if inv["ast_pass"]["status"]!="ok":
        print(f"WARNING: AST pass failed ({inv['ast_pass'].get('error')}); Python call resolution is missing from this scan.", file=sys.stderr)
    from .sarif import to_sarif
    for name,data in [("inventory.json",inv),("migration-plan.json",pl),("attestation-bundle.json",b),("aegis.sarif",to_sarif(inv))]:
        open(os.path.join(out,name),"w").write(json.dumps(data,indent=2))
    md=["# Aegis-PQC Migration Report","",f"Repo: `{os.path.abspath(root)}`  |  Files scanned: {inv['files_scanned']}  |  Lines: {inv['lines_scanned']}",
        f"**Findings: {inv['finding_count']}** ({inv['confirmed_count']} confirmed at confidence >= {inv['confidence_threshold']}, {inv['needs_review_count']} need review; exposures and the breakdown below count confirmed non-test findings)  |  Harvest-now-decrypt-later exposures: **{inv['hndl_exposures']}**  |  Trust-now-forge-later exposures: **{inv.get('tnfl_exposures',0)}** (long-lived: **{inv.get('tnfl_long_lived',0)}**)","",
        f"Suppressed: {len(inv['suppressions']['applied'])} (file sha3 `{(inv['suppressions']['sha3'] or 'none')[:16]}`, {len(inv['suppressions']['expired'])} expired entries not applied)  |  Baseline: {inv['baseline']['known']} known, {inv['baseline']['new']} new, {len(inv['baseline']['resolved'])} resolved","",
        "NIST IR 8547 (final): quantum-vulnerable public-key crypto deprecated after 2030, disallowed after 2035.",
        "Standards coverage: FIPS 203 ML-KEM (key establishment) | FIPS 204 ML-DSA (signatures) | FIPS 205 SLH-DSA (hash-based long-lived signatures)","","## By algorithm"]
    md[3:3]=_unscanned_lines(inv)  # directly after the Repo: line
    for a,c in inv["by_algorithm"].items(): md.append(f"- {a}: {c}")
    pq=inv.get("pqc_present") or {}
    if pq.get("algorithms"):
        md+=["","## Post-quantum already in use",f"Non-test code already uses {', '.join(pq['algorithms'])} in {len(pq['files'])} file(s): "+", ".join(f"`{x}`" for x in pq["files"][:10])+(" ..." if len(pq["files"])>10 else "")]
    md+=_policy_section(inv)
    md+=["","## Migration plan"]
    for s in pl["steps"]:
        md.append(f"- [{s['priority']}] {s['algorithm']} x{s['sites']} -> {s['replacement']}")
        if s.get("pqc_note"): md.append(f"  - Post-quantum present: {s['pqc_note']}")
        if s.get("tnfl_action"): md.append(f"  - TNFL: {s['tnfl_action']}")
        for n in s.get("policy_notes",()): md.append(f"  - Policy: {n}")
        if s.get("policy_violation"): md.append(f"  - Sites: {', '.join(s['locations'][:10])}"+(" ..." if len(s["locations"])>10 else ""))
        if s.get("tls_first_flight"): md.append(f"  - TLS budget: {s['tls_first_flight']['note']}")
    md+=["","## Attestation bundle (inventory only: a scan executes no migration and no mutation gate)",f"Merkle root: `{b['merkle_root']}`  |  Verdict: **{b['verdict']}**  |  Signature: {b['signature']['status']}"]
    open(os.path.join(out,"REPORT.md"),"w").write("\n".join(md)+"\n")
    print("\n".join(md)); print(f"\nArtifacts written to {out}/")
    return 0
if __name__=="__main__": raise SystemExit(main())


def _policy_opt(args):
    """--policy NAME (default nist-default), or None after printing a usage error."""
    from . import policy_profile
    if "--policy" not in args: return policy_profile.DEFAULT
    i=args.index("--policy")
    try: return policy_profile.check(args[i+1] if i+1<len(args) else "")
    except ValueError as e: print(e, file=sys.stderr); return None


def _unscanned_lines(inv):
    """The report's warnings about source that was not looked at, each its own paragraph; nothing when there is none."""
    out=[x for head, rest in unscanned.warnings(inv) for x in ("", f"**{head}** {rest}")]
    return out+[""] if out else []


def _inventory_bundle(inv, pl, policy):
    """An inventory-only bundle records which parameter sets the scanned code names when a policy asked for them."""
    from . import policy_profile
    used=(inv.get("policy") or {}).get("parameter_sets")
    return bundle(inv, pl, policy=policy,
                  policy_parameters=policy_profile.record(used, policy, False) if used is not None else None)


def _policy_section(inv):
    pol=inv.get("policy")
    if not pol: return []
    r=pol["required"]
    md=["",f"## Policy: {pol['profile']}",f"Required parameter sets: {r['key_establishment']} (key establishment), {r['signature']} (signatures), {r['long_lived']} (long-lived signing)."]
    if not pol["violations"]: md.append("No post-quantum parameter set below the policy was found in non-test code. Classical findings are listed under the migration plan.")
    for v in pol["violations"]:
        md.append(f"- **NON-COMPLIANT** {v['algorithm']} x{len(v['sites'])}: {pol['profile']} requires {v['required']} (first site `{v['sites'][0]}`)")
    from . import policy_profile
    return md+[f"- Note: {policy_profile.SLH_NOTE}.", f"- Note: {policy_profile.HYBRID_NOTE}. This report checks parameter sets; it is not a CNSA 2.0 compliance statement."]


def _plan_cmd(args):
    """aegis plan <repo> [--policy P] [--out FILE]: the migration plan alone, as JSON."""
    try: opts, pos = _value_flags(args, ("--policy", "--out", "--suppressions", "--baseline"))
    except ValueError as e: print(e); return 2
    policy=_policy_opt(args)
    if policy is None: return 2
    if len(pos)!=1: print("usage: aegis plan <repo> [--policy nist-default|cnsa-2.0] [--out FILE] [--suppressions FILE] [--baseline FILE]"); return 2
    if not os.path.isdir(pos[0]): print(f"not a directory: {pos[0]}"); return 2
    last=lambda k: (opts[k] or [None])[-1]
    pl=plan(scan_path(pos[0], suppressions=last("--suppressions"), baseline=last("--baseline"), policy=policy))
    pl={**pl, "policy_profile": policy}
    text=json.dumps(pl, indent=2)
    if last("--out"):
        with open(last("--out"),"w") as f: f.write(text+"\n")
        print(f"Plan: {len(pl['steps'])} step(s) under {policy} -> {last('--out')}")
    else: print(text)
    return 0


def _bench_cmd(args):
    from .bench import run_benchmarks
    sample=args[0] if args else "examples/vuln-sample"
    res=run_benchmarks(sample)
    os.makedirs("reports", exist_ok=True)
    json.dump(res, open("reports/benchmarks.json","w"), indent=2)
    print(json.dumps(res, indent=2)); return 0


def _kms_check_cmd(args):
    from .kms_signer import kms_status
    print(json.dumps(kms_status(), indent=2)); return 0


def _map_cmd(args):
    from .callgraph import build_callgraph
    inv=scan_path(args[0]); cg=build_callgraph(args[0], inv["findings"])
    print(f"Call graph: {cg['nodes']} functions, {cg['edges']} edges")
    for hs in cg["hotspots"][:10]:
        print(f"  {hs['function']} ({hs['file']}) crypto={','.join(hs['crypto_algorithms'])} direct_callers={hs['direct_callers']} transitive_callers={hs['transitive_callers']}")
    return 0


def _cbom_cmd(args):
    """aegis cbom <repo> [--policy P] [--out FILE] [--name NAME] [--for dependency-track]: the CycloneDX 1.6 CBOM alone."""
    from .cbom import build_cbom, for_dependency_track, summary
    try: opts, pos = _value_flags(args, ("--policy", "--out", "--name", "--for", "--suppressions", "--baseline"))
    except ValueError as e: print(e); return 2
    policy=_policy_opt(args)
    if policy is None: return 2
    if len(pos)!=1 or (opts["--for"] or ["dependency-track"])[-1]!="dependency-track" or not os.path.isdir(pos[0]):
        print("usage: aegis cbom <repo> [--policy nist-default|cnsa-2.0] [--out FILE] [--name NAME] [--for dependency-track] [--suppressions FILE] [--baseline FILE]"); return 2
    last=lambda k: (opts[k] or [None])[-1]
    out=last("--out") or "cbom.json"
    inv=scan_path(pos[0], suppressions=last("--suppressions"), baseline=last("--baseline"), policy=policy)
    cb=build_cbom(inv, last("--name") or os.path.basename(os.path.abspath(pos[0]))); s=summary(cb)
    if last("--for"): cb=for_dependency_track(cb)
    with open(out,"w",encoding="utf-8") as f: json.dump(cb, f, indent=2); f.write("\n")
    print(f"CBOM: {out} | {s['assets']} assets in {s['locations']} locations | HNDL {s['hndl_assets']} | TNFL {s['tnfl_assets']} | CycloneDX 1.6")
    return 0


def _dashboard_cmd(args):
    from .cbom import build_cbom, summary
    from .dashboard import build_dashboard
    target=args[0]; name=args[args.index("--name")+1] if "--name" in args else os.path.basename(os.path.abspath(target))
    out=args[args.index("--out")+1] if "--out" in args else "aegis-dashboard.html"
    fs=json.load(open(args[args.index("--fleet-status")+1])) if "--fleet-status" in args else None  # from `aegis fleet status --json`
    inv=scan_path(target); cb=build_cbom(inv, name)
    open(out.replace(".html","-cbom.json"),"w").write(json.dumps(cb,indent=2))
    open(out,"w").write(build_dashboard(inv, plan(inv)["steps"], cb, target, name, fleet_status=fs))
    print(f"Dashboard: {out} | CBOM: {out.replace('.html','-cbom.json')} | assets={summary(cb)['assets']} progress steps={len(plan(inv)['steps'])}")
    return 0


def _si_image_for(repo):
    from . import sandbox_image as si
    return si.image_for(repo)


def _sandbox_cmd(args):
    from . import sandbox_image as si
    if args[0:1]==["build"]:
        py=args[args.index("--python")+1] if "--python" in args and args.index("--python")+1<len(args) else None
        if py is not None and py not in si.PYTHON_BASES:
            print(f"--python: no pinned base for {py}; known: {', '.join(sorted(si.PYTHON_BASES))}"); return 2
        rust="--rust" in args; go="--go" in args
        if rust+go+(py is not None)>1:
            print("--rust, --go and --python are exclusive"); return 2
        native="--native-libs" in args
        tc=args[args.index("--toolchain")+1] if "--toolchain" in args and args.index("--toolchain")+1<len(args) else None
        if (native or "--toolchain" in args) and not rust:
            print("--toolchain and --native-libs apply to --rust only"); return 2
        tag=args[args.index("--tag")+1] if "--tag" in args else (si.GO_LOCAL_TAG if go else si.rust_tag(tc, native) if rust else si.local_tag(py))
        try: rc=si.build(tag, py, rust=rust, go=go, toolchain=tc, native_libs=native)
        except ValueError as e: print(f"--toolchain: {e}"); return 2
        if rc==0: print(f"built {tag}. Use it with: --image {tag}  (or export AEGIS_SANDBOX_IMAGE={tag})")
        return rc
    if args[0:1]==["show"]:
        print(si.default_image()); return 0
    print("usage: aegis sandbox build [--tag TAG] [--python 3.13 | --rust [--toolchain 1.90.0] [--native-libs] | --go] | aegis sandbox show"); return 2


def _sign_pae_cmd(args):
    """Software fallback for the Core's DSSE hook: sign `aegis-core dsse-pae` output with the local key file."""
    from .dsse import sign_pae_software
    if len(args) != 3 or args[1] != "--out":
        print("usage: aegis sign-pae <pae-file> --out <sig-file>   (prints the keyid for aegis-core dsse-envelope)")
        return 2
    with open(args[0], "rb") as f:
        kid, sig = sign_pae_software(f.read())
    with open(args[2], "wb") as f:
        f.write(sig)
    print(kid)
    return 0


def _export_dsse_cmd(args):
    from .dsse import envelope
    if not args: print("usage: aegis export-dsse <run-record.json> [--out envelope.json]"); return 2
    with open(args[0]) as f: env=envelope(json.load(f))
    out=args[args.index("--out")+1] if "--out" in args else args[0].rsplit(".json",1)[0]+".dsse.json"
    with open(out,"w") as f: json.dump(env,f,indent=2)
    print(f"DSSE envelope (in-toto Statement v1): {out}  keyid {env['signatures'][0]['keyid'][:16]}..."); return 0


def _baseline_cap(args):
    """--max-baseline-failures N for the verify commands (default 0). Raises ValueError on a bad value."""
    if "--max-baseline-failures" not in args:
        return 0
    i=args.index("--max-baseline-failures")
    if i+1>=len(args): raise ValueError("--max-baseline-failures needs a value")
    try: n=int(args[i+1])
    except ValueError: raise ValueError(f"--max-baseline-failures: not an integer: {args[i+1]!r}") from None
    if n<0: raise ValueError("--max-baseline-failures must not be negative")
    return n


def _verify_dsse_cmd(args):
    from .dsse import verify
    from .signing import trusted_from_env
    if not args: print("usage: aegis verify-dsse <envelope.json> --trust <fingerprint> [--max-baseline-failures N]"); return 2
    try: cap=_baseline_cap(args[1:])
    except ValueError as e: print(e); return 2
    trusted=_trust_args(args[1:]) or trusted_from_env()
    if not trusted: print("no trusted signer pinned (pass --trust <fingerprint> or set AEGIS_TRUSTED_KEYS)"); return 2
    with open(args[0]) as f: ok,checks=verify(json.load(f),trusted,cap)
    print(json.dumps(checks,indent=2)); print("VERIFIED" if ok else "FAILED"); return 0 if ok else 1


def _verify_bundle_cmd(args):
    from .signing import trusted_from_env, verify_bundle
    if not args: print("usage: aegis verify-bundle <attestation-bundle.json> --trust <fingerprint> [--max-baseline-failures N] [--require-system-gates] [--require-policy nist-default|cnsa-2.0]"); return 2
    want=_require_policy(args[1:])
    if want is False: return 2
    try: cap=_baseline_cap(args[1:])
    except ValueError as e: print(e); return 2
    trusted=_trust_args(args[1:]) or trusted_from_env()
    with open(args[0]) as f: data=json.load(f)
    ok,msg=verify_bundle(data.get("bundle", data), trusted, cap, require_system_gates="--require-system-gates" in args[1:])
    if ok and want:
        from .policy_profile import rejection
        why=rejection(data.get("bundle", data), want)
        ok,msg=(False,why) if why else (True,f"{msg}; policy {want} parameter sets enforced")
    print(msg); return 0 if ok else 1


def _require_policy(args):
    """--require-policy NAME: the name, None when absent, False after printing a usage error."""
    from . import policy_profile
    if "--require-policy" not in args: return None
    i=args.index("--require-policy")
    try: return policy_profile.check(args[i+1] if i+1<len(args) else "")
    except ValueError as e: print(f"--require-policy: {e}"); return False


def migrate_cmd(argv):
    """scan -> map -> refactor (PY-ED25519-001) -> differential tests -> real mutation gate -> signed bundle"""
    from .migrate import main as run
    return run("py-ed25519", argv)


def migrate_rs_cmd(argv):
    from .migrate import main as run
    return run("rs-ed25519", argv)


def migrate_kex_cmd(argv):
    from .migrate import main as run
    return run("py-x25519", argv)


def migrate_go_cmd(argv):
    from .migrate import main as run
    return run("go", argv)


def fuzz_cmd(argv):
    import json as _json

    from .fuzz import fuzz_tree
    tree=argv[0]; cases=500; seed=42
    if "--cases" in argv: cases=int(argv[argv.index("--cases")+1])
    mode, stats, vectors = fuzz_tree(tree, cases, seed)
    out={"tree":tree,"mode":mode,"seed":seed,"stats":stats}
    os.makedirs("reports", exist_ok=True)
    path=os.path.join(tree,"fuzz-report.json"); _json.dump(out, open(path,"w"), indent=2)
    if vectors: _json.dump({"description":"Cross-language hybrid Ed25519 + ML-DSA-65 test vectors. Layout: header AEGIS-HYBRID-2, big-endian u16 Ed25519 signature length (64), Ed25519 sig, ML-DSA-65 sig. Both halves sign the header bytes, one 0x00 byte, then the payload.","vectors":vectors}, open(os.path.join(tree,"test-vectors.json"),"w"), indent=2)
    print(f"Fuzz mode: {mode} | cases: {stats['cases']} | passed: {stats['passed']}")
    for k,v in stats.items():
        if k not in ("cases","passed","failures"): print(f"  {k}: {v}")
    print(f"  failures: {len(stats['failures'])}")
    print(f"Report: {path}" + (" | Vectors: "+os.path.join(tree,"test-vectors.json") if vectors else ""))
    return 0 if stats["passed"] else 1

def reanchor_cmd(argv):
    import json as _json

    from . import rfc3161
    from .reanchor import reanchor, verify_anchor
    if argv and argv[0]=="verify":
        from .signing import trusted_from_env
        require_tsa="--require-tsa" in argv; require_rekor="--require-rekor" in argv
        try: opts, pos = _value_flags([a for a in argv[1:] if a not in ("--require-tsa","--require-rekor")], ("--trust", "--tsa-trust", "--anchored-not-after", "--rekor-key"))
        except ValueError as e: print(e); return 2
        if len(pos)!=2: print("Usage: python -m aegis reanchor verify <anchor.json> <file> --trust <ml-fp> --trust <slh-fp> [--tsa-trust <sha256>...] [--anchored-not-after <ISO-8601>] [--require-tsa] [--rekor-key <log-key.pem>...] [--require-rekor]"); return 2
        cutoff=(opts["--anchored-not-after"] or [None])[-1]
        if cutoff is not None:
            import datetime as _dt
            try: ok_tz=_dt.datetime.fromisoformat(cutoff.replace("Z","+00:00")).tzinfo is not None
            except ValueError: ok_tz=False
            if not ok_tz: print("--anchored-not-after must be an ISO 8601 time with a timezone"); return 2
        with open(pos[0]) as f: anchor=_json.load(f)
        with open(pos[1],"rb") as f: evidence=f.read()
        tsa=[t.lower().replace(":","") for t in opts["--tsa-trust"]] or rfc3161.trusted_from_env()
        from . import rekor as _rekor
        rkeys=[open(p,"rb").read() for p in opts["--rekor-key"]] or _rekor.pins_from_env()
        checks=verify_anchor(anchor, evidence, [t.lower() for t in opts["--trust"]] or trusted_from_env(), tsa, cutoff, require_tsa,
                             rkeys, require_rekor)
        print(_json.dumps(checks, indent=2))
        return 0 if checks["verdict"].startswith("ANCHORED") else 1
    from .keystore import KeyMissing
    from . import rekor as _rekor
    try: opts, pos = _value_flags(argv, ("--tsa", "--rekor"))
    except ValueError as e: print(e); return 2
    if len(pos)!=1: print("Usage: python -m aegis reanchor <file> [--tsa URL] [--rekor https://REKOR]  (--rekor publishes the payload's SHA-256 to that public log)"); return 2
    path=pos[0]
    with open(path,"rb") as f: evidence=f.read()
    try: anchor=reanchor(evidence, label=os.path.basename(path).replace("|","_"), tsa_url=(opts["--tsa"] or [None])[-1],
                        rekor_url=(opts["--rekor"] or [None])[-1])
    except (KeyMissing, rfc3161.TimestampError, _rekor.RekorError) as e: print(f"REFUSED: {e}"); return 1
    out=path+".anchor.json"
    with open(out,"w") as f: _json.dump(anchor, f, indent=2)
    print(f"Re-anchored {path} ({len(evidence)} bytes)")
    print(f"  evidence SHA3-256: {anchor['evidence_sha3_256'][:24]}...")
    print("  ML-DSA-65 (FIPS 204): signed | SLH-DSA-SHA2-128f (FIPS 205): signed")
    if "rfc3161" in anchor: print(f"  {rfc3161.describe(anchor['rfc3161'])}")
    if "rekor" in anchor: print(f"  Rekor: logIndex {anchor['rekor']['log_index']} in log {anchor['rekor']['log_id'][:16]}... (pin the log key with --rekor-key)")
    print(f"  Anchor record: {out}")
    return 0

def _value_flags(argv, names):
    """Split argv into {flag: [values]} for the given value-taking flags, and positional arguments."""
    opts, pos, i = {n: [] for n in names}, [], 0
    while i < len(argv):
        if argv[i] in names:
            if i+1 >= len(argv): raise ValueError(f"{argv[i]} needs a value")
            opts[argv[i]].append(argv[i+1]); i += 2; continue
        if argv[i].startswith("--"): raise ValueError(f"unknown option {argv[i]}")
        pos.append(argv[i]); i += 1
    return opts, pos

def _trust_args(argv):
    return [argv[i+1].lower() for i,a in enumerate(argv) if a=="--trust" and i+1<len(argv)]

def keygen_cmd(argv):
    """Create signing keys explicitly. Never overwrites existing keys."""
    from . import keystore
    from .reanchor import keygen as anchor_keygen
    from .signing import keygen as bundle_keygen
    which=argv[0] if argv else "all"
    if which=="--show":
        return keygen_show()
    if which=="cnsa-2.0":
        # Not part of "all": bundles under --policy cnsa-2.0 are signed with ML-DSA-87, a separate key and pin.
        try: print(f"bundle key (ML-DSA-87, --policy cnsa-2.0) fingerprint: {bundle_keygen('ML-DSA-87')}")
        except FileExistsError as e: print(f"refusing to overwrite existing key: {e.filename}"); keygen_show(); return 1
        print(f"key stored under {keystore.home()} (mode 0600)."); return 0
    if which=="operator":
        # Not part of "all": it needs a person at a terminal to choose the passphrase.
        from .fleet import operator_key
        try:
            fp=operator_key.keygen()
        except FileExistsError as e:
            print(f"refusing to overwrite existing key: {e.filename}"); keygen_show(); return 1
        except operator_key.OperatorKeyError as e:
            print(f"operator key not created: {e}"); return 1
        print(f"operator key (ML-DSA-65) fingerprint: {fp}")
        print(f"sealed under your passphrase in {keystore.home()} (mode 0600). List the fingerprint in aegis-fleet.toml [ledger] operators.")
        return 0
    try:
        if which in ("bundle","all"):
            print(f"bundle key (ML-DSA-65) fingerprint: {bundle_keygen()}")
        if which in ("anchor","all"):
            ml,slh=anchor_keygen()
            print(f"anchor key ML-DSA-65 fingerprint:  {ml}")
            print(f"anchor key SLH-DSA fingerprint:    {slh}")
    except FileExistsError as e:
        print(f"refusing to overwrite existing key: {e.filename}"); keygen_show(); return 1
    print(f"keys stored under {keystore.home()} (mode 0600). Publish the fingerprints; verifiers pin them with --trust.")
    return 0

def keygen_show():
    """Print fingerprints of existing keys (what verifiers pin with --trust)."""
    from . import keystore
    found=False
    for name,fields in (("aegis.key.json",[("bundle key (ML-DSA-65)","public_key")]),
                        ("aegis-mldsa87.key.json",[("bundle key (ML-DSA-87, --policy cnsa-2.0)","public_key")]),
                        ("anchor.key.json",[("anchor key ML-DSA-65","ml_pk"),("anchor key SLH-DSA","slh_pk")])):
        try: d=keystore.load(name)
        except keystore.KeyMissing: continue
        found=True
        for label,f in fields: print(f"{label} fingerprint: {keystore.fp(keystore.unb64(d[f]))}")
    from .fleet import operator_key  # its own loader validates the record (key_id == fp(public_key), KDF, AEAD)
    try:
        print(f"operator key (ML-DSA-65) fingerprint: {operator_key.fingerprint()}"); found=True
    except keystore.KeyMissing: pass
    except operator_key.OperatorKeyError as e:
        print(f"operator key (ML-DSA-65): {e}"); found=True
    if not found: print(f"no keys under {keystore.home()}; run `python -m aegis keygen`")
    return 0 if found else 1

def _provider_choices():
    from .inference.adapters.openai_compat import PROVIDER_PRESETS
    return ["anthropic","bedrock","vertex","foundry","anthropic-compat","openai-compat",*PROVIDER_PRESETS]


def _size(text):
    import argparse
    if not re.fullmatch(r"[1-9]\d{0,5}[mg]", text):
        raise argparse.ArgumentTypeError(f"expected a size such as 512m or 4g, got {text!r}")
    return text


def _seconds(text):
    import argparse
    if not re.fullmatch(r"[1-9]\d{0,5}", text):
        raise argparse.ArgumentTypeError(f"expected a number of seconds, got {text!r}")
    return int(text)


def _limits(a):
    """The sandbox's resource limits: the defaults, with what the operator raised."""
    from dataclasses import replace

    from .sandbox import SandboxLimits
    given = {"tmp_size": a.sandbox_tmp, "memory": a.sandbox_memory, "timeout_s": a.sandbox_timeout}
    return replace(SandboxLimits(), **{k: v for k, v in given.items() if v})


def _provider_args(ap):
    ap.add_argument("--provider", default="anthropic", choices=_provider_choices(),
                    help="a Claude platform, a named endpoint (hosted or local), or any endpoint speaking the "
                         "OpenAI Chat Completions (openai-compat) or Anthropic Messages (anthropic-compat) protocol")
    ap.add_argument("--model"); ap.add_argument("--region"); ap.add_argument("--project")
    ap.add_argument("--base-url", help="endpoint URL: https, or http on localhost. Required for openai-compat and "
                    "anthropic-compat; overrides a named endpoint's URL; a gateway in front of the Claude API for anthropic")
    ap.add_argument("--api-key-env", metavar="VAR", help="environment variable holding the endpoint's key (default: "
                    "the named endpoint's, AEGIS_OPENAI_COMPAT_API_KEY or AEGIS_ANTHROPIC_COMPAT_API_KEY). Keys are "
                    "never passed as flags")
    ap.add_argument("--sandbox", default="docker", choices=["docker","none"])
    ap.add_argument("--allow-git-host", action="append", default=[], metavar="HOST",
                    help="accept Rust git dependencies from HOST when Cargo.lock pins them to a full commit (repeatable)")
    ap.add_argument("--test-exclude", action="append", default=[], metavar="CRATE", type=_crate,
                    help="leave CRATE out of a Rust workspace's tests, for one that cannot build offline; refused for a "
                         "crate a work item changes, and recorded in the signed test command (repeatable)")
    ap.add_argument("--test-skip", action="append", default=[], metavar="TEST", type=_test_name,
                    help="leave out one Go or Rust test by its exact name (Rust: with its module path, module::test), for one the "
                         "sandbox cannot run (network, raw sockets, Docker, a TPM); refused for a test in a work item's own package, and recorded in the signed test command (repeatable)")
    ap.add_argument("--sandbox-tmp", type=_size, metavar="SIZE", help="temporary space for builds and tests (default 512m; it counts as memory)")
    ap.add_argument("--sandbox-memory", type=_size, metavar="SIZE", help="memory limit (default 2g)")
    ap.add_argument("--sandbox-timeout", type=_seconds, metavar="SECONDS", help="limit for one test run (default 600)")
    ap.add_argument("--image", default=None, help="sandbox image (default: $AEGIS_SANDBOX_IMAGE or the signed ghcr.io image for this version)")
    ap.add_argument("--allow-unsandboxed", action="store_true")
    ap.add_argument("--index-url", default=None, help="package index for the dependency-resolve phase (operator-set; "
                    "the repository can never choose it). Default: PyPI")
    ap.add_argument("--deps-cache", default=None, help="dependency cache root (default: $AEGIS_DEPS_CACHE or ~/.cache/aegis/deps)")
    ap.add_argument("--no-resolve-deps", action="store_true", help="skip the dependency-resolve phase")
    ap.add_argument("--deps-max-resolve-gib", type=float, default=2.0,
                    help="hard size cap for one dependency resolve; over it the run HOLDs (default 2)")
    ap.add_argument("--deps-cache-max-gib", type=float, default=20.0,
                    help="LRU-evict the dependency cache above this total (default 20)")
    ap.add_argument("--egress-host", action="append", default=[],
                    help="extra host the resolve phase may reach (the index host, and for PyPI "
                         "files.pythonhosted.org, are always allowed)")
    ap.add_argument("--require-locked-deps", action="store_true",
                    help="HOLD unless the repository's dependencies are hash-locked")
    ap.add_argument("--attempts", type=int, default=4)
    ap.add_argument("--test-attempts", type=int, default=3)
    ap.add_argument("--max-baseline-failures", type=_non_negative_int, default=0, metavar="N",
                    help="tolerate up to N tests that already fail before any change (pytest only, at least one test "
                         "passing); they are signed into each bundle (format 1.4), which verifiers reject unless the "
                         "relying party passes --max-baseline-failures too (default 0: any baseline failure HOLDs)")
    ap.add_argument("--no-fallbacks", action="store_true")
    ap.add_argument("--agent-loop", action="store_true",
                    help="let the model explore the repository with read-only tools before it submits (the gates are unchanged)")
    ap.add_argument("--tool-mode", default="native", choices=["native","json"],
                    help="json: tools called as JSON objects in plain text, for models without native tool calling")
    ap.add_argument("--max-turns", type=int, default=24, metavar="N",
                    help="replies the model may give per phase in --agent-loop, reading included (default 24); it is told "
                         "how many are left")
    ap.add_argument("--max-tool-calls", type=int, default=8, metavar="N")
    ap.add_argument("--token-ceiling", type=int, default=None, metavar="N")
    ap.add_argument("--agent-transcript", metavar="FILE",
                    help='replay a recorded agent transcript ({"model", "turns"}); implies --agent-loop, ignores --provider/--model')


def _crypto_backend(text):
    import argparse
    from .providers import check
    try: return check(text)
    except ValueError as e: raise argparse.ArgumentTypeError(str(e)) from None
def _policy_arg(ap):
    from .policy_profile import DEFAULT, PROFILES
    ap.add_argument("--policy", choices=list(PROFILES), default=DEFAULT,
                    help="compliance profile: nist-default (ML-KEM-768, ML-DSA-65) or cnsa-2.0 (ML-KEM-1024, "
                         "ML-DSA-87; bundles signed with ML-DSA-87, see `aegis keygen cnsa-2.0`). Recorded in the "
                         "signed bundle; verifiers enforce it with --require-policy")


def _non_negative_int(v):
    import argparse
    try:
        n = int(v)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not an integer: {v!r}") from None
    if n < 0:
        raise argparse.ArgumentTypeError("must not be negative")
    return n


def _usage_error(msg):
    print(msg, file=sys.stderr)
    raise SystemExit(2)


def _make_port(a):
    port=_make_base_port(a)
    if getattr(a, "agent_loop", False) or getattr(a, "agent_transcript", None):
        from .remediate.agent_loop import AgentLoopPort, LoopBudgets
        return AgentLoopPort(port, LoopBudgets(max_turns=a.max_turns, max_tool_calls=a.max_tool_calls,
                                               token_ceiling=a.token_ceiling), a.tool_mode)
    return port


def _make_base_port(a):
    if getattr(a, "agent_transcript", None):
        from .inference.adapters.recorded_agent import RecordedAgentAdapter
        try:
            return RecordedAgentAdapter.from_file(a.agent_transcript)
        except ValueError as e:
            _usage_error(f"--agent-transcript: {e}")
    from .inference.adapters.openai_compat import PROVIDER_PRESETS
    key_env=getattr(a, "api_key_env", None)
    if a.provider in PROVIDER_PRESETS:
        from .inference.adapters import OpenAICompatPort
        if not a.model:
            _usage_error(f"--provider {a.provider} needs --model")
        preset=PROVIDER_PRESETS[a.provider]
        try:
            return OpenAICompatPort(a.base_url or preset["base_url"], a.model,
                                    api_key_env=key_env or preset["api_key_env"])
        except ValueError as e:
            _usage_error(f"--base-url: {e}")
    if a.provider=="openai-compat":
        from .inference.adapters import OpenAICompatPort
        if not (a.base_url and a.model):
            raise SystemExit("--provider openai-compat needs --base-url and --model")
        try:
            return OpenAICompatPort(a.base_url, a.model, **({"api_key_env": key_env} if key_env else {}))
        except ValueError as e:
            _usage_error(f"--base-url: {e}")
    if a.provider=="anthropic-compat" and not (a.base_url and a.model):
        raise SystemExit("--provider anthropic-compat needs --base-url and --model")
    if a.base_url and a.provider not in ("anthropic","anthropic-compat"):
        _usage_error(f"--base-url does not apply to --provider {a.provider}")
    if key_env and a.provider!="anthropic-compat":
        _usage_error(f"--api-key-env does not apply to --provider {a.provider}; it reads its own SDK's credentials")
    try:
        import anthropic  # noqa: F401
    except ImportError:
        raise _MissingSDK(f"--provider {a.provider} needs the Anthropic SDK: pip install 'aegis-pqc[agents]'") from None
    from .inference.adapters import AnthropicPort
    kw={}
    if a.provider=="bedrock" and a.region: kw["aws_region"]=a.region
    if a.provider=="vertex": kw.update({k:v for k,v in (("project_id",a.project),("region",a.region)) if v})
    if a.base_url: kw["base_url"]=a.base_url
    if a.provider=="anthropic-compat" and key_env: kw["api_key_env"]=key_env
    try:
        return AnthropicPort(platform=a.provider, model=a.model, fallbacks=not a.no_fallbacks, **kw)
    except ValueError as e:
        _usage_error(f"--base-url: {e}")


def _crate(value):
    import argparse
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_-]*", value): raise argparse.ArgumentTypeError(f"not a crate name: {value!r}")
    return value


def _test_name(value):
    import argparse
    if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(::[A-Za-z_][A-Za-z0-9_]*)*", value):
        raise argparse.ArgumentTypeError(f"not a Go or Rust test name: {value!r}")
    return value


def _deps_opts(a):
    from .deps import DEFAULT_INDEX
    return {"deps_cache": a.deps_cache, "index_url": a.index_url or DEFAULT_INDEX, "resolve_deps": not a.no_resolve_deps,
            "require_locked": a.require_locked_deps,
            "deps_max_resolve_bytes": int(a.deps_max_resolve_gib * 1024 ** 3),
            "deps_cache_max_bytes": int(a.deps_cache_max_gib * 1024 ** 3), "egress_hosts": a.egress_host,
            "git_hosts": tuple(getattr(a, "allow_git_host", ())), "test_exclude": tuple(getattr(a, "test_exclude", ())),
            "test_skip": tuple(getattr(a, "test_skip", ()))}


class _MissingSDK(SystemExit):
    """The model SDK is not installed. Fatal only when a work item needs the model."""


def _tls_args(ap):
    ap.add_argument("--no-tls", action="store_true", help="leave out the Rust TLS step (docs/TLS-HYBRID.md)")
    ap.add_argument("--tls-driver", action="append", default=[], metavar="CRATE=FILE",
                    help="a file with `fn drive(port: u16)` that makes CRATE open wss://localhost:<port> (repeatable)")
    ap.add_argument("--tls-features", action="append", default=[], metavar="CRATE=NAME[,NAME]",
                    help="cargo features to turn on for CRATE's TLS client, beside the default ones (repeatable)")
    ap.add_argument("--tls-test-skip", action="append", default=[], metavar="CRATE=TEST[,TEST]",
                    help="leave out tests of CRATE by exact name in the TLS step, for ones the sandbox cannot run (a TPM, a "
                         "live network); the signed record names them (repeatable)")


def _tls_step(a, only=None):
    """The TLS step for remediate and preflight, or None (--no-tls, or a rerun of single work items)."""
    pairs={}
    for flag, given in (("--tls-driver", a.tls_driver), ("--tls-features", a.tls_features), ("--tls-test-skip", a.tls_test_skip)):
        for x in given:
            name, _, value = x.partition("=")
            if not (name and value): _usage_error(f"{flag}: expected CRATE=VALUE, got {x!r}")
            had=pairs.setdefault(flag, {})
            had[name]=had[name]+","+value if flag=="--tls-test-skip" and name in had else value
    skips={k: tuple(sorted(set(v.split(",")))) for k, v in pairs.get("--tls-test-skip", {}).items()}
    for t in (t for v in skips.values() for t in v):
        if not re.fullmatch(r"[A-Za-z_]\w*(::\w+)*", t): _usage_error(f"--tls-test-skip: not a Rust test name: {t!r}")
    drivers={}
    for name, path in pairs.get("--tls-driver", {}).items():
        try:
            with open(path, encoding="utf-8") as f: drivers[name]=f.read()
        except (OSError, UnicodeDecodeError) as e: _usage_error(f"--tls-driver: cannot read {path} ({type(e).__name__})")
    if a.no_tls or only: return None
    from .remediate import tls_step
    return tls_step.TlsStep(tls_step.docker_runner(a.sandbox), drivers,
                            {k: tuple(f for f in v.split(",") if f) for k, v in pairs.get("--tls-features", {}).items()},
                            policy=a.policy, git_hosts=a.allow_git_host, extra_hosts=a.egress_host, skip_tests=skips)


def _print_tls(rows, out=None):
    for r in rows or []:
        print(f"TLS  {r['package'] or r['directory'] or '.'}  {r['pattern'] or '-'}  {r['verdict']}")
        ks=r.get("key_share") or {}
        if ks: print("  ClientHello key shares: " + " -> ".join(str(ks[k]) for k in ("original", "patched") if k in ks))
        if r.get("also_covers"): print(f"  same manifest line as {', '.join(r['also_covers'])} (their ClientHello is not measured)")
        if out and r.get("patch"): print(f"  patch: {out}/{r['patch']}")


def _verify_run_cmd(argv):
    """aegis verify-run <remediation-run.json> [--trust <fingerprint>...] [--require-policy <profile>]"""
    import json as _json

    from . import runrecord
    try: opts, pos = _value_flags(argv, ("--trust", "--require-policy"))
    except ValueError as e: print(e); return 2
    if len(pos)!=1: print("Usage: python -m aegis verify-run <remediation-run.json> [--trust <fingerprint>...] [--require-policy <profile>]"); return 2
    want=_require_policy(argv)
    if want is False: return 2
    try:
        with open(pos[0], encoding="utf-8") as f: rec=_json.load(f)
    except (OSError, ValueError) as e:
        print(f"cannot read run record: {type(e).__name__}"); return 2
    ok, msg = runrecord.verify(rec, [t.lower() for t in opts["--trust"]] or None)
    if ok and want:
        why = runrecord.policy_rejection(rec, want)
        ok, msg = (False, why) if why else (True, msg)
    print(("VALID: " if ok else "INVALID: ") + msg)
    if ok:
        for it in rec.get("items", []):
            print(f"  {it.get('id')}  {it.get('verdict')}")
        for t in rec.get("tls", []):
            print(f"  TLS {t.get('package')}  {t.get('verdict')}")
    return 0 if ok else 1


def remediate_cmd(argv):
    """aegis remediate <repo> --out <dir> [provider options]"""
    import argparse
    ap=argparse.ArgumentParser(prog="aegis remediate")
    ap.add_argument("repo"); ap.add_argument("--out", required=True); _provider_args(ap)
    ap.add_argument("--scope", help="pilot scope file (default: the bundled aegis/scope/pilot-v7.json)")
    ap.add_argument("--rollout", choices=["staged", "cutover"],
                    help="rollout strategy for Python signature items (Ed25519, RSA, ECDSA) (default: the scope's "
                         "rollout, staged for Python signature policies in pilot-v7); Go, Rust and key-exchange "
                         "items are always cutover")
    _policy_arg(ap)
    ap.add_argument("--security-level", choices=["L1", "L3", "L5"], default=None,
                    help="NIST security level of the migration output (default: the --policy profile's; cnsa-2.0 "
                         "accepts only L5): L1 = ML-DSA-44 / ML-KEM-512, L3 (nist-default) = "
                         "ML-DSA-65 / ML-KEM-768, L5 = ML-DSA-87 / ML-KEM-1024 (NIST category 5 parameter sets)")
    ap.add_argument("--crypto-backend", "--crypto-provider", dest="crypto_provider", type=_crypto_backend,
                    default="pqcrypto", metavar="NAME[,NAME]",
                    help="library for ML-DSA / ML-KEM in the output, at most one per language: Python pqcrypto "
                         "(default) or pyca (= openssl: pyca/cryptography >= 48); Go stdlib (default: crypto/mldsa, Go "
                         "1.27+) or circl; Rust rustcrypto (default) or aws-lc-rs. Aegis does not check whether the "
                         "deployment runs a FIPS 140-3 validated module")
    ap.add_argument("--scope-override", metavar="REASON",
                    help="let out-of-scope items proceed (never failed policy preconditions); the reason is "
                         "logged in the run record and signed into each bundle, and verifiers reject it by default")
    ap.add_argument("--no-rule-first", action="store_true",
                    help="do not try the matching deterministic template patch before the model "
                         "(always off when replaying an answer book, whose calls are numbered)")
    ap.add_argument("--answers", metavar="DIR", help="answer-book mode: replay this repository's answers from "
                    "DIR/NN-<op>.json (no API calls; a missing answer writes its request file there and the item "
                    "HOLDs; see inference/adapters/answer_book.py). Overrides --provider")
    ap.add_argument("--answers-model", default="unknown-model", help="model name recorded for --answers runs")
    ap.add_argument("--only", action="append", metavar="WORK_ITEM",
                    help="run only this work item (repeatable); others are listed as not requested. "
                         "Used by `aegis supervisor` to rerun a held item")
    _tls_args(ap)
    ap.add_argument("--escalate-issues", metavar="OWNER/REPO",
                    help="opt-in: open one GitHub issue (via gh) per HOLD work item and kind on OWNER/REPO, never "
                         "duplicated across runs. Off by default; every work item HOLD is always written to "
                         "<out>/escalations.jsonl")
    a=ap.parse_args(argv)
    tls=_tls_step(a, a.only)
    from . import policy_profile
    try: a.security_level=policy_profile.resolve_level(a.policy, a.security_level)
    except ValueError as e: print(e); return 2
    from . import scope as scopes
    from .remediate.orchestrator import Budgets, Orchestrator
    from .sandbox import SandboxRunner
    try:
        sc=scopes.load(a.scope)
    except scopes.ScopeError as e:
        print(f"invalid scope: {e}"); return 2
    if a.scope_override is not None and not a.scope_override.strip():
        print("--scope-override needs a non-empty reason"); return 2
    if a.answers and (a.agent_loop or a.agent_transcript):
        print("--answers replays single-shot runs; use --agent-transcript for agent-loop replay"); return 2
    if a.answers:
        from .inference.adapters import AnswerBookPort
        if not os.path.isdir(a.answers):
            print(f"--answers: not a directory: {a.answers}"); return 2
        port=AnswerBookPort(a.answers, model=a.answers_model)
    else:
        try: port, no_model=_make_port(a), None
        except _MissingSDK as e:
            if tls is None or not tls.plan(a.repo): raise
            port, no_model=None, e  # the TLS step may be all there is to do, and it calls no model
    runner=SandboxRunner(backend=a.sandbox, image=a.image or _si_image_for(a.repo), limits=_limits(a))
    ready=held=None
    if not a.answers:
        # Zero-token preflight before any model call: the model is only called if at least one item can ship.
        # Replays (--answers) skip it so their numbered calls stay byte-identical.
        pre=Orchestrator(None, runner, Budgets(), allow_unsandboxed=a.allow_unsandboxed, scope=sc,
                         scope_override=a.scope_override,
                         rollout=a.rollout, max_baseline_failures=a.max_baseline_failures,
                         security_level=a.security_level, crypto_provider=a.crypto_provider, policy=a.policy, tls=tls,
                         **_deps_opts(a)).preflight(a.repo, os.path.join(a.out, "preflight"))
        ready=[i for i in (pre.get("ready") or []) if not a.only or i in a.only]
        if not ready:
            for r in pre.get("items") or []:
                print(f"{r['id']}  {r.get('policy', '')}  {r.get('directory') or '.'}  {r['verdict']}")
            if not (pre.get("signer") or {}).get("ready", True):
                print(f"no bundle signing key: run `aegis setup {a.repo}` (creates it once, never overwrites)")
            print(f"Preflight: no item is READY, so no model was called. Report: {a.out}/preflight/preflight.json")
            if not pre.get("tls"):
                return 1
            port, ready = None, None  # the TLS step is all that is left; it calls no model
            held={r["id"]: r["verdict"] for r in pre.get("items") or []}
        else:
            print(f"Preflight: {len(ready)} READY item(s): {', '.join(ready)}")
            if no_model: raise no_model
    o=Orchestrator(port, runner,
                   Budgets(patch_attempts=a.attempts, test_attempts=a.test_attempts),
                   allow_unsandboxed=a.allow_unsandboxed, scope=sc, scope_override=a.scope_override, rollout=a.rollout,
                   rule_first=not a.no_rule_first and not getattr(a, "answers", None),
                   max_baseline_failures=a.max_baseline_failures, security_level=a.security_level,
                   crypto_provider=a.crypto_provider, policy=a.policy, tls=tls, **_deps_opts(a))
    if a.escalate_issues:
        from .fleet.forge import GhCliForge
        o.escalation_forge, o.escalation_repo = GhCliForge(), a.escalate_issues
    print(f"Scope: {sc.id}@{sc.version} sha3={sc.sha3}" + (f"  OVERRIDE: {a.scope_override}" if a.scope_override else ""))
    if held is not None:
        rec=o.run(a.repo, a.out, held=held)
    elif ready is not None:
        rec=o.run(a.repo, a.out, only=set(ready))
    else:
        rec=o.run(a.repo, a.out, only=set(a.only)) if a.only else o.run(a.repo, a.out)
    for it in rec["items"]:
        print(f"{it['id']}  {it['policy']}  {it['directory'] or '.'}  attempts={it['attempts']}  "
              f"patch={it.get('patch_source', 'model')}  {it['verdict']}")
        if it.get("baseline_tolerated"):
            from .remediate.orchestrator import tolerated_note
            print("  " + tolerated_note(it["baseline_tolerated"]))
    _print_tls(rec.get("tls"), a.out)
    print(f"Run record: {a.out}/remediation-run.json ({(rec.get('signature') or {}).get('status', 'UNSIGNED')})"
          f"  |  patched tree: {a.out}/tree")
    esc=getattr(o, "last_escalation", None) or {}
    if esc.get("count"):
        print(f"Escalations: {esc['count']} HOLD(s) in {a.out}/escalations.jsonl"
              + (f"  (write failed: {esc['write_error']})" if esc.get("write_error") else ""))
        for r in esc.get("forge", []):
            print(f"  issue {r['status']}: {r.get('url') or r.get('error')}")
    if a.answers:
        from .inference.adapters.answer_book import pending
        left=pending(a.answers)
        print(f"Answer book: {len(left)} request(s) awaiting an answer" + "".join(f"\n  {p}" for p in left))
    done=[it["verdict"]=="SHIP" for it in rec["items"]]
    done+=[t["verdict"]=="SHIP" or t["verdict"].startswith("ALREADY-HYBRID") for t in rec.get("tls", [])]
    return 0 if done and all(done) else 1


def setup_cmd(argv):
    """aegis setup <repo>: everything both migration paths need, idempotent. Creates the bundle signing key only if
    none exists, builds the sandbox image the repository needs if it is not present, and saves the Python image choice
    so no AEGIS_SANDBOX_IMAGE export is needed. Exit 0 ready, 1 build failed, 2 usage or no matching sandbox Python."""
    from . import keystore
    from . import sandbox_image as si
    from .signing import keygen as bundle_keygen
    if len(argv) != 1 or argv[0].startswith("-"):
        print("usage: aegis setup <repo>"); return 2
    repo = argv[0]
    if not os.path.isdir(repo):
        print(f"not a directory: {repo}"); return 2
    from . import __version__
    go = si.is_go(repo)
    rust = si.is_cargo(repo)
    try:
        py = None if rust or go else si.python_for(repo)
    except ValueError as e:
        print(f"no matching sandbox: {e}"); return 2
    try:
        d = keystore.load("aegis.key.json")
        fp, state = keystore.fp(keystore.unb64(d["public_key"])), "existing"
    except keystore.KeyMissing:
        fp, state = bundle_keygen(), "created"
    print(f"bundle key (ML-DSA-65) fingerprint: {fp}  ({state}; verifiers pin it with --trust)")
    tag = si.GO_LOCAL_TAG if go else si.RUST_LOCAL_TAG if rust else si.local_tag(py)
    if si.image_present(tag) and si.image_version(tag) == __version__:
        print(f"sandbox image {tag}: present (built by Aegis {__version__})")
    else:
        why = "built by another Aegis version" if si.image_present(tag) else "not built yet"
        print(f"sandbox image {tag}: building ({why}; a few minutes once; tests run in it with no network)")
        if si.build(tag=tag, python=py, rust=rust, **({"go": True} if go else {})) != 0:
            print(f"sandbox build failed for {tag}; is Docker running?"); return 1
    print(f"runs on this repository pick {tag} automatically (chosen per repository; nothing global is saved)")
    if os.environ.get("AEGIS_SANDBOX_IMAGE"):
        print(f"note: AEGIS_SANDBOX_IMAGE={os.environ['AEGIS_SANDBOX_IMAGE']} is set and overrides that choice; "
              "unset it to use the image built here")
    print("\nReady. Either path gives a signed SHIP or a structured HOLD (sandbox, 100% mutation gate, signing on):")
    print(f"  your model, Aegis drives:   aegis remediate {repo} --out out/run --agent-loop --provider anthropic")
    print(f"  your coding agent drives:   claude mcp add aegis-pqc -- aegis mcp --workspace {os.path.abspath(repo)}")
    print(f"  check a SHIP:               aegis verify-bundle out/run/tree/.aegis/attestations/<work_item>.json --trust {fp}")
    return 0


def preflight_cmd(argv):
    """aegis preflight <repo> --out <dir>: the checks `aegis remediate` makes before any model call (bundle signer,
    eligibility, dependency resolution with the sandbox Python check, baseline tests), with no model call. Exit 0 when
    at least one work item or TLS crate is READY, 1 otherwise."""
    import argparse
    ap=argparse.ArgumentParser(prog="aegis preflight")
    ap.add_argument("repo"); ap.add_argument("--out", required=True); _provider_args(ap)
    ap.add_argument("--scope", help="pilot scope file (default: the bundled aegis/scope/pilot-v7.json)")
    ap.add_argument("--rollout", choices=["staged", "cutover"]); _policy_arg(ap)
    ap.add_argument("--scope-override", metavar="REASON"); _tls_args(ap)
    a=ap.parse_args(argv)
    tls=_tls_step(a)
    from . import scope as scopes
    from .remediate.orchestrator import Orchestrator
    from .sandbox import SandboxRunner
    try:
        sc=scopes.load(a.scope)
    except scopes.ScopeError as e:
        print(f"invalid scope: {e}"); return 2
    o=Orchestrator(None, SandboxRunner(backend=a.sandbox, image=a.image or _si_image_for(a.repo), limits=_limits(a)), allow_unsandboxed=a.allow_unsandboxed,
                   scope=sc, scope_override=a.scope_override, rollout=a.rollout, policy=a.policy,
                   max_baseline_failures=a.max_baseline_failures, tls=tls, **_deps_opts(a))
    rep=o.preflight(a.repo, a.out)
    print(f"Signer: {'ready' if rep['signer']['ready'] else 'NOT READY: ' + rep['signer'].get('hint', '')}")
    print(f"Dependencies: {rep['dependencies'].get('status')}  |  baseline tests pass: {rep['baseline_tests_pass']}")
    for it in rep["items"]:
        print(f"{it['id']}  {it['policy']}  {it['directory'] or '.'}  {it['verdict']}")
        if it.get("next_step"):
            print(f"  {it['action']}: {it['next_step']}")
    _print_tls(rep.get("tls"))
    print(f"Preflight report: {a.out}/preflight.json (no model was called)")
    return 0 if rep["ready"] or any(t["verdict"]=="READY" for t in rep.get("tls", [])) else 1


def qualify_cmd(argv):
    """aegis qualify --out <dir> [--fixtures DIR] [--repo PATH ...] [provider options]
    Calls the chosen model for every fixture: this spends tokens on the configured account."""
    import argparse
    ap=argparse.ArgumentParser(prog="aegis qualify")
    ap.add_argument("--out", required=True); ap.add_argument("--fixtures")
    ap.add_argument("--repo", action="append", default=[]); _provider_args(ap)
    ap.add_argument("--answers", metavar="DIR", help="answer-book mode: replay answers from DIR/<target>/NN-<op>.json "
                    "and write a request file for each missing one (no API calls; see inference/adapters/answer_book.py)")
    ap.add_argument("--answers-model", default="unknown-model", help="model name recorded for --answers runs")
    a=ap.parse_args(argv)
    from .qualify import DEFAULT_FIXTURES, discover, qualify, summary
    from .remediate.orchestrator import Budgets
    from .sandbox import SandboxRunner
    if a.answers and (a.agent_loop or a.agent_transcript):
        print("--answers replays single-shot runs; use --agent-transcript for agent-loop replay"); return 2
    fx=a.fixtures or DEFAULT_FIXTURES
    targets=(discover(fx) if os.path.isdir(fx) else [])+[(os.path.basename(os.path.abspath(r)), r) for r in a.repo]
    if not targets:
        print("no fixtures or repositories to qualify against (pass --fixtures or --repo)"); return 2
    if a.answers:
        from .inference.adapters import AnswerBookPort
        port_for=lambda name: AnswerBookPort(os.path.join(a.answers, name), model=a.answers_model)
    else:
        port_for=lambda _name: _make_port(a)
    rep=qualify(port_for, targets, a.out, SandboxRunner(backend=a.sandbox, image=a.image, limits=_limits(a)),
                Budgets(patch_attempts=a.attempts, test_attempts=a.test_attempts), allow_unsandboxed=a.allow_unsandboxed,
                max_baseline_failures=a.max_baseline_failures, **_deps_opts(a))
    print(summary(rep)); print(f"Report: {a.out}/qualification-report.json")
    if a.answers:
        from .inference.adapters.answer_book import pending
        left=pending(a.answers)
        print(f"Answer book: {len(left)} request(s) awaiting an answer" + "".join(f"\n  {p}" for p in left))
    return 0
