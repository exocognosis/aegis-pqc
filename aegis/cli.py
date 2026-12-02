import json
import os
import sys

from .attest import bundle
from .planner import plan
from .scanner import scan_path


def main(argv=None):
    argv=argv or sys.argv[1:]
    if argv and argv[0]=="migrate":
        return migrate_cmd(argv[1:])
    if argv and argv[0]=="bench":
        from .bench import run_benchmarks
        sample=argv[1] if len(argv)>1 else "examples/vuln-sample"
        res=run_benchmarks(sample)
        os.makedirs("reports", exist_ok=True)
        json.dump(res, open("reports/benchmarks.json","w"), indent=2)
        print(json.dumps(res, indent=2)); return 0
    if argv and argv[0]=="bench-scanner":
        from .scanner_bench import main as bench_scanner_main
        return bench_scanner_main(argv[1:])
    if argv and argv[0]=="kms-check":
        from .kms_signer import kms_status
        print(json.dumps(kms_status(), indent=2)); return 0
    if argv and argv[0]=="map":
        from .callgraph import build_callgraph
        inv=scan_path(argv[1]); cg=build_callgraph(argv[1], inv["findings"])
        print(f"Call graph: {cg['nodes']} functions, {cg['edges']} edges")
        for hs in cg["hotspots"][:10]:
            print(f"  {hs['function']} ({hs['file']}) crypto={','.join(hs['crypto_algorithms'])} direct_callers={hs['direct_callers']} transitive_callers={hs['transitive_callers']}")
        return 0
    if argv and argv[0]=="dashboard":
        from .cbom import build_cbom
        from .dashboard import build_dashboard
        target=argv[1]; name=argv[argv.index("--name")+1] if "--name" in argv else os.path.basename(os.path.abspath(target))
        out=argv[argv.index("--out")+1] if "--out" in argv else "aegis-dashboard.html"
        inv=scan_path(target); cb=build_cbom(inv, name)
        open(out.replace(".html","-cbom.json"),"w").write(json.dumps(cb,indent=2))
        open(out,"w").write(build_dashboard(inv, plan(inv)["steps"], cb, target, name))
        print(f"Dashboard: {out} | CBOM: {out.replace('.html','-cbom.json')} | assets={cb['summary']['assets']} progress steps={len(plan(inv)['steps'])}")
        return 0
    if argv and argv[0]=="reanchor-artifact":
        from .reanchor_artifact import cli_main as _ra; return _ra(argv[1:])
    if argv and argv[0]=="reanchor":
        return reanchor_cmd(argv[1:])
    if argv and argv[0]=="fuzz":
        return fuzz_cmd(argv[1:])
    if argv and argv[0]=="migrate-go":
        return migrate_go_cmd(argv[1:])
    if argv and argv[0]=="migrate-kex":
        return migrate_kex_cmd(argv[1:])
    if argv and argv[0]=="migrate-rs":
        return migrate_rs_cmd(argv[1:])
    if argv and argv[0]=="remediate":
        return remediate_cmd(argv[1:])
    if argv and argv[0]=="qualify":
        return qualify_cmd(argv[1:])
    if argv and argv[0]=="keygen":
        return keygen_cmd(argv[1:])
    if argv and argv[0]=="verify-bundle":
        from .signing import trusted_from_env, verify_bundle
        trusted=_trust_args(argv[2:]) or trusted_from_env()
        with open(argv[1]) as f: data=json.load(f)
        ok,msg=verify_bundle(data.get("bundle", data), trusted)
        print(msg); return 0 if ok else 1
    if not argv or argv[0] not in ("scan",):
        print("Usage:\n  python -m aegis scan <repo> [--out dir] [--suppressions FILE] [--baseline FILE] [--write-baseline FILE]\n  python -m aegis migrate <py-ed25519-service> [out-dir]\n  python -m aegis migrate-rs <rs-ed25519-service> [out-dir]\n  python -m aegis keygen [bundle|anchor|all]\n  python -m aegis remediate <repo> --out <dir> [--provider anthropic|bedrock|vertex|foundry|openai-compat] [--scope FILE] [--scope-override REASON]\n  python -m aegis qualify --out <dir> [--fixtures DIR] [--repo PATH] [provider options]\n  python -m aegis verify-bundle <attestation-bundle.json> --trust <fingerprint>\n  python -m aegis reanchor <file> | reanchor verify <anchor.json> <file> --trust <ml-fp> --trust <slh-fp>")
        return 2
    root=argv[1] if len(argv)>1 else "."
    out="reports"
    if "--out" in argv: out=argv[argv.index("--out")+1]
    os.makedirs(out,exist_ok=True)
    opt=lambda k: argv[argv.index(k)+1] if k in argv else None
    inv=scan_path(root, suppressions=opt("--suppressions"), baseline=opt("--baseline")); pl=plan(inv); b=bundle(inv,pl)
    if opt("--write-baseline"):
        from .suppress import baseline_document
        open(opt("--write-baseline"),"w").write(json.dumps(baseline_document(inv),indent=2)+"\n")
    for e in inv["suppressions"]["expired"]:
        print(f"NOTE: expired suppression not applied ({e.get('id') or e.get('path')}, expired {e['expires']}): {e['reason']}", file=sys.stderr)
    if inv["ast_pass"]["status"]!="ok":
        print(f"WARNING: AST pass failed ({inv['ast_pass'].get('error')}); Python call resolution is missing from this scan.", file=sys.stderr)
    for name,data in [("inventory.json",inv),("migration-plan.json",pl),("attestation-bundle.json",b)]:
        open(os.path.join(out,name),"w").write(json.dumps(data,indent=2))
    md=["# Aegis-PQC Migration Report","",f"Repo: `{inv['root']}`  |  Files scanned: {inv['files_scanned']}  |  Lines: {inv['lines_scanned']}",
        f"**Findings: {inv['finding_count']}** ({inv['confirmed_count']} confirmed at confidence >= {inv['confidence_threshold']}, {inv['needs_review_count']} need review; exposures and the breakdown below count confirmed non-test findings)  |  Harvest-now-decrypt-later exposures: **{inv['hndl_exposures']}**  |  Trust-now-forge-later exposures: **{inv.get('tnfl_exposures',0)}** (long-lived: **{inv.get('tnfl_long_lived',0)}**)","",
        f"Suppressed: {len(inv['suppressions']['applied'])} (file sha3 `{(inv['suppressions']['sha3'] or 'none')[:16]}`, {len(inv['suppressions']['expired'])} expired entries not applied)  |  Baseline: {inv['baseline']['known']} known, {inv['baseline']['new']} new, {len(inv['baseline']['resolved'])} resolved","",
        "NIST IR 8547 (final): quantum-vulnerable public-key crypto deprecated after 2030, disallowed after 2035.",
        "Standards coverage: FIPS 203 ML-KEM (key establishment) | FIPS 204 ML-DSA (signatures) | FIPS 205 SLH-DSA (hash-based long-lived signatures)","","## By algorithm"]
    for a,c in inv["by_algorithm"].items(): md.append(f"- {a}: {c}")
    md+=["","## Migration plan"]
    for s in pl["steps"]:
        md.append(f"- [{s['priority']}] {s['algorithm']} x{s['sites']} -> {s['replacement']}")
        if s.get("tnfl_action"): md.append(f"  - TNFL: {s['tnfl_action']}")
    md+=["","## Attestation bundle (inventory only: a scan executes no migration and no mutation gate)",f"Merkle root: `{b['merkle_root']}`  |  Verdict: **{b['verdict']}**  |  Signature: {b['signature']['status']}"]
    open(os.path.join(out,"REPORT.md"),"w").write("\n".join(md)+"\n")
    print("\n".join(md)); print(f"\nArtifacts written to {out}/")
    return 0
if __name__=="__main__": raise SystemExit(main())

def migrate_cmd(argv):
    """scan -> map -> refactor (PY-ED25519-001) -> differential tests -> real mutation gate -> signed bundle"""
    import json as _json

    from .mapper import map_dependencies
    from .mutate_run import run_mutation_gate
    from .refactor import refactor_py_ed25519
    src=argv[0]; out_dir=argv[1] if len(argv)>1 else "reports/migrated"
    inv=scan_path(src); depmap=map_dependencies(inv)
    ref=refactor_py_ed25519(src, out_dir)
    mg=run_mutation_gate(out_dir)
    pl=plan(inv)
    gate_summary={"total_mutants":mg["applicable"],"killed":mg["killed"],"kill_rate":mg["kill_rate"],
                  "required_kill_rate":1.0,"passed":mg["passed"],"detail":mg}
    b=bundle(inv, pl, gate_summary)
    os.makedirs("reports", exist_ok=True)
    _json.dump({"inventory":inv,"plan":pl,"dependency_map":depmap,"refactor":ref,"mutation_gate":mg,"bundle":b},
               open(os.path.join(out_dir,"aegis-run.json"),"w"), indent=2, default=str)
    print(f"Refactor: {ref['pattern']} -> {out_dir}")
    print(f"Dependency map order: {depmap['migration_order']}")
    print(f"Baseline tests pass: {mg['baseline_tests_pass']}")
    for m in mg["mutants"]: print(f"  mutant {m['mutant']}: {m['status']}")
    print(f"Mutation gate: {'PASSED' if mg['passed'] else 'FAILED'} ({mg['killed']}/{mg['applicable']})")
    print(f"Bundle: verdict {b['verdict']} | signature {b['signature']['status']} | merkle {b['merkle_root'][:16]}...")
    print(f"Full run record: {out_dir}/aegis-run.json")
    return 0 if mg["passed"] and b["verdict"]=="SHIP" else 1

def migrate_rs_cmd(argv):
    import json as _json

    from .mapper import map_dependencies
    from .mutate_run import RS_MUTANTS, run_mutation_gate_cmd
    from .refactor_rs import refactor_rs_ed25519
    src=argv[0]; out_dir=argv[1] if len(argv)>1 else "reports/migrated-rs"
    inv=scan_path(src); depmap=map_dependencies(inv)
    ref=refactor_rs_ed25519(src, out_dir)
    mg=run_mutation_gate_cmd(out_dir, RS_MUTANTS, ["cargo","test","--quiet"])
    pl=plan(inv)
    gate_summary={"total_mutants":mg["applicable"],"killed":mg["killed"],"kill_rate":mg["kill_rate"],
                  "required_kill_rate":1.0,"passed":mg["passed"],"detail":mg}
    b=bundle(inv, pl, gate_summary)
    _json.dump({"inventory":inv,"plan":pl,"dependency_map":depmap,"refactor":ref,"mutation_gate":mg,"bundle":b},
               open(os.path.join(out_dir,"aegis-run.json"),"w"), indent=2, default=str)
    print(f"Refactor: {ref['pattern']} -> {out_dir}")
    print(f"Baseline cargo tests pass: {mg['baseline_tests_pass']}")
    for m in mg["mutants"]: print(f"  mutant {m['mutant']}: {m['status']}")
    print(f"Mutation gate: {'PASSED' if mg['passed'] else 'FAILED'} ({mg['killed']}/{mg['applicable']})")
    print(f"Bundle: verdict {b['verdict']} | signature {b['signature']['status']} | merkle {b['merkle_root'][:16]}...")
    return 0 if mg["passed"] and b["verdict"]=="SHIP" else 1

def migrate_kex_cmd(argv):
    import json as _json

    from .mapper import map_dependencies
    from .mutate_run import KEX_MUTANTS, run_mutation_gate_cmd
    from .refactor_kex import refactor_py_x25519
    src=argv[0]; out_dir=argv[1] if len(argv)>1 else "reports/migrated-kex"
    inv=scan_path(src); depmap=map_dependencies(inv)
    ref=refactor_py_x25519(src, out_dir)
    mg=run_mutation_gate_cmd(out_dir, KEX_MUTANTS, [sys.executable,"-m","pytest","-q","tests/"])
    pl=plan(inv)
    gate_summary={"total_mutants":mg["applicable"],"killed":mg["killed"],"kill_rate":mg["kill_rate"],
                  "required_kill_rate":1.0,"passed":mg["passed"],"detail":mg}
    b=bundle(inv, pl, gate_summary)
    _json.dump({"inventory":inv,"plan":pl,"dependency_map":depmap,"refactor":ref,"mutation_gate":mg,"bundle":b},
               open(os.path.join(out_dir,"aegis-run.json"),"w"), indent=2, default=str)
    print(f"Refactor: {ref['pattern']} -> {out_dir}")
    print(f"Baseline tests pass: {mg['baseline_tests_pass']}")
    for m in mg["mutants"]: print(f"  mutant {m['mutant']}: {m['status']}")
    print(f"Mutation gate: {'PASSED' if mg['passed'] else 'FAILED'} ({mg['killed']}/{mg['applicable']})")
    print(f"Bundle: verdict {b['verdict']} | signature {b['signature']['status']} | merkle {b['merkle_root'][:16]}...")
    return 0 if mg["passed"] and b["verdict"]=="SHIP" else 1

def migrate_go_cmd(argv):
    import json as _json

    from .mapper import map_dependencies
    from .mutate_run import GO_MUTANTS, run_mutation_gate_cmd
    from .refactor_go import refactor_go_ed25519
    src=argv[0]; out_dir=argv[1] if len(argv)>1 else "reports/migrated-go"
    inv=scan_path(src); depmap=map_dependencies(inv)
    ref=refactor_go_ed25519(src, out_dir)
    mg=run_mutation_gate_cmd(out_dir, GO_MUTANTS, ["go","test","./..."])
    pl=plan(inv)
    gate_summary={"total_mutants":mg["applicable"],"killed":mg["killed"],"kill_rate":mg["kill_rate"],
                  "required_kill_rate":1.0,"passed":mg["passed"],"detail":mg}
    b=bundle(inv, pl, gate_summary)
    _json.dump({"inventory":inv,"plan":pl,"dependency_map":depmap,"refactor":ref,"mutation_gate":mg,"bundle":b},
               open(os.path.join(out_dir,"aegis-run.json"),"w"), indent=2, default=str)
    print(f"Refactor: {ref['pattern']} -> {out_dir}")
    print(f"Baseline go tests pass: {mg['baseline_tests_pass']}")
    for m in mg["mutants"]: print(f"  mutant {m['mutant']}: {m['status']}")
    print(f"Mutation gate: {'PASSED' if mg['passed'] else 'FAILED'} ({mg['killed']}/{mg['applicable']})")
    print(f"Bundle: verdict {b['verdict']} | signature {b['signature']['status']} | merkle {b['merkle_root'][:16]}...")
    return 0 if mg["passed"] and b["verdict"]=="SHIP" else 1

def fuzz_cmd(argv):
    import json as _json

    from .fuzz import fuzz_tree
    tree=argv[0]; cases=500; seed=42
    if "--cases" in argv: cases=int(argv[argv.index("--cases")+1])
    mode, stats, vectors = fuzz_tree(tree, cases, seed)
    out={"tree":tree,"mode":mode,"seed":seed,"stats":stats}
    os.makedirs("reports", exist_ok=True)
    path=os.path.join(tree,"fuzz-report.json"); _json.dump(out, open(path,"w"), indent=2)
    if vectors: _json.dump({"description":"Cross-language hybrid Ed25519 + ML-DSA-65 test vectors. Verify: header AEGIS-HYBRID-1, then Ed25519 sig (64B), then ML-DSA-65 sig, both over payload.","vectors":vectors}, open(os.path.join(tree,"test-vectors.json"),"w"), indent=2)
    print(f"Fuzz mode: {mode} | cases: {stats['cases']} | passed: {stats['passed']}")
    for k,v in stats.items():
        if k not in ("cases","passed","failures"): print(f"  {k}: {v}")
    print(f"  failures: {len(stats['failures'])}")
    print(f"Report: {path}" + (" | Vectors: "+os.path.join(tree,"test-vectors.json") if vectors else ""))
    return 0 if stats["passed"] else 1

def reanchor_cmd(argv):
    import json as _json

    from .reanchor import reanchor, verify_anchor
    if argv[0]=="verify":
        from .signing import trusted_from_env
        with open(argv[1]) as f: anchor=_json.load(f)
        with open(argv[2],"rb") as f: evidence=f.read()
        checks=verify_anchor(anchor, evidence, _trust_args(argv[3:]) or trusted_from_env()); print(_json.dumps(checks, indent=2))
        return 0 if checks["verdict"].startswith("ANCHORED") else 1
    from .keystore import KeyMissing
    path=argv[0]
    with open(path,"rb") as f: evidence=f.read()
    try: anchor=reanchor(evidence, label=os.path.basename(path).replace("|","_"))
    except KeyMissing as e: print(e); return 1
    out=path+".anchor.json"; _json.dump(anchor, open(out,"w"), indent=2)
    print(f"Re-anchored {path} ({len(evidence)} bytes)")
    print(f"  evidence SHA3-256: {anchor['evidence_sha3_256'][:24]}...")
    print("  ML-DSA-65 (FIPS 204): signed | SLH-DSA-SHA2-128f (FIPS 205): signed")
    print(f"  Anchor record: {out}")
    return 0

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
                        ("anchor.key.json",[("anchor key ML-DSA-65","ml_pk"),("anchor key SLH-DSA","slh_pk")])):
        try: d=keystore.load(name)
        except keystore.KeyMissing: continue
        found=True
        for label,f in fields: print(f"{label} fingerprint: {keystore.fp(keystore.unb64(d[f]))}")
    if not found: print(f"no keys under {keystore.home()}; run `python -m aegis keygen`")
    return 0 if found else 1

def _provider_args(ap):
    ap.add_argument("--provider", default="anthropic", choices=["anthropic","bedrock","vertex","foundry","openai-compat"])
    ap.add_argument("--model"); ap.add_argument("--base-url"); ap.add_argument("--region"); ap.add_argument("--project")
    ap.add_argument("--sandbox", default="docker", choices=["docker","none"])
    ap.add_argument("--image", default="python:3.12-slim-bookworm")
    ap.add_argument("--allow-unsandboxed", action="store_true")
    ap.add_argument("--index-url", default=None, help="package index for the dependency-resolve phase (operator-set; "
                    "the repository can never choose it). Default: PyPI")
    ap.add_argument("--deps-cache", default=None, help="dependency cache root (default: $AEGIS_DEPS_CACHE or ~/.cache/aegis/deps)")
    ap.add_argument("--no-resolve-deps", action="store_true", help="skip the dependency-resolve phase")
    ap.add_argument("--require-locked-deps", action="store_true",
                    help="HOLD unless the repository's dependencies are hash-locked")
    ap.add_argument("--attempts", type=int, default=4)
    ap.add_argument("--test-attempts", type=int, default=3)
    ap.add_argument("--no-fallbacks", action="store_true")


def _make_port(a):
    if a.provider=="openai-compat":
        from .inference.adapters import OpenAICompatPort
        if not (a.base_url and a.model):
            raise SystemExit("--provider openai-compat needs --base-url and --model")
        return OpenAICompatPort(a.base_url, a.model)
    from .inference.adapters import AnthropicPort
    kw={}
    if a.provider=="bedrock" and a.region: kw["aws_region"]=a.region
    if a.provider=="vertex": kw.update({k:v for k,v in (("project_id",a.project),("region",a.region)) if v})
    return AnthropicPort(platform=a.provider, model=a.model, fallbacks=not a.no_fallbacks, **kw)


def _deps_opts(a):
    from .deps import DEFAULT_INDEX
    return {"deps_cache": a.deps_cache, "index_url": a.index_url or DEFAULT_INDEX, "resolve_deps": not a.no_resolve_deps,
            "require_locked": a.require_locked_deps}


def remediate_cmd(argv):
    """aegis remediate <repo> --out <dir> [provider options]"""
    import argparse
    ap=argparse.ArgumentParser(prog="aegis remediate")
    ap.add_argument("repo"); ap.add_argument("--out", required=True); _provider_args(ap)
    ap.add_argument("--scope", help="pilot scope file (default: the bundled aegis/scope/pilot-v2.json)")
    ap.add_argument("--scope-override", metavar="REASON",
                    help="let out-of-scope items proceed (never failed policy preconditions); the reason is "
                         "logged in the run record and signed into each bundle, and verifiers reject it by default")
    a=ap.parse_args(argv)
    from . import scope as scopes
    from .remediate.orchestrator import Budgets, Orchestrator
    from .sandbox import SandboxRunner
    try:
        sc=scopes.load(a.scope)
    except scopes.ScopeError as e:
        print(f"invalid scope: {e}"); return 2
    if a.scope_override is not None and not a.scope_override.strip():
        print("--scope-override needs a non-empty reason"); return 2
    o=Orchestrator(_make_port(a), SandboxRunner(backend=a.sandbox, image=a.image),
                   Budgets(patch_attempts=a.attempts, test_attempts=a.test_attempts),
                   allow_unsandboxed=a.allow_unsandboxed, scope=sc, scope_override=a.scope_override, **_deps_opts(a))
    print(f"Scope: {sc.id}@{sc.version} sha3={sc.sha3}" + (f"  OVERRIDE: {a.scope_override}" if a.scope_override else ""))
    rec=o.run(a.repo, a.out)
    for it in rec["items"]:
        print(f"{it['id']}  {it['policy']}  {it['directory'] or '.'}  attempts={it['attempts']}  {it['verdict']}")
    print(f"Run record: {a.out}/remediation-run.json  |  patched tree: {a.out}/tree")
    return 0 if rec["items"] and all(it["verdict"]=="SHIP" for it in rec["items"]) else 1


def qualify_cmd(argv):
    """aegis qualify --out <dir> [--fixtures DIR] [--repo PATH ...] [provider options]
    Calls the chosen model for every fixture: this spends tokens on the configured account."""
    import argparse
    ap=argparse.ArgumentParser(prog="aegis qualify")
    ap.add_argument("--out", required=True); ap.add_argument("--fixtures")
    ap.add_argument("--repo", action="append", default=[]); _provider_args(ap)
    a=ap.parse_args(argv)
    from .qualify import DEFAULT_FIXTURES, discover, qualify, summary
    from .remediate.orchestrator import Budgets
    from .sandbox import SandboxRunner
    fx=a.fixtures or DEFAULT_FIXTURES
    targets=(discover(fx) if os.path.isdir(fx) else [])+[(os.path.basename(os.path.abspath(r)), r) for r in a.repo]
    if not targets:
        print("no fixtures or repositories to qualify against (pass --fixtures or --repo)"); return 2
    rep=qualify(lambda _name: _make_port(a), targets, a.out, SandboxRunner(backend=a.sandbox, image=a.image),
                Budgets(patch_attempts=a.attempts, test_attempts=a.test_attempts), allow_unsandboxed=a.allow_unsandboxed,
                **_deps_opts(a))
    print(summary(rep)); print(f"Report: {a.out}/qualification-report.json")
    return 0
