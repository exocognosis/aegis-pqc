import sys, json, os
from .scanner import scan_path
from .planner import plan
from .attest import bundle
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
    if argv and argv[0]=="keygen":
        return keygen_cmd(argv[1:])
    if argv and argv[0]=="verify-bundle":
        from .signing import verify_bundle, trusted_from_env
        trusted=_trust_args(argv[2:]) or trusted_from_env()
        with open(argv[1]) as f: data=json.load(f)
        ok,msg=verify_bundle(data.get("bundle", data), trusted)
        print(msg); return 0 if ok else 1
    if not argv or argv[0] not in ("scan",):
        print("Usage:\n  python -m aegis scan <repo> [--out dir]\n  python -m aegis migrate <py-ed25519-service> [out-dir]\n  python -m aegis migrate-rs <rs-ed25519-service> [out-dir]\n  python -m aegis keygen [bundle|anchor|all]\n  python -m aegis verify-bundle <attestation-bundle.json> --trust <fingerprint>\n  python -m aegis reanchor <file> | reanchor verify <anchor.json> <file> --trust <ml-fp> --trust <slh-fp>")
        return 2
    root=argv[1] if len(argv)>1 else "."
    out="reports"
    if "--out" in argv: out=argv[argv.index("--out")+1]
    os.makedirs(out,exist_ok=True)
    inv=scan_path(root); pl=plan(inv); b=bundle(inv,pl)
    for name,data in [("inventory.json",inv),("migration-plan.json",pl),("attestation-bundle.json",b)]:
        open(os.path.join(out,name),"w").write(json.dumps(data,indent=2))
    md=["# Aegis-PQC Migration Report","",f"Repo: `{inv['root']}`  |  Files scanned: {inv['files_scanned']}  |  Lines: {inv['lines_scanned']}",
        f"**Findings: {inv['finding_count']}**  |  Harvest-now-decrypt-later exposures: **{inv['hndl_exposures']}**  |  Trust-now-forge-later exposures: **{inv.get('tnfl_exposures',0)}** (long-lived: **{inv.get('tnfl_long_lived',0)}**)","",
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
    from .refactor import refactor_py_ed25519
    from .mutate_run import run_mutation_gate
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
    from .refactor_rs import refactor_rs_ed25519
    from .mutate_run import run_mutation_gate_cmd, RS_MUTANTS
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
    from .refactor_kex import refactor_py_x25519
    from .mutate_run import run_mutation_gate_cmd, KEX_MUTANTS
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
    from .refactor_go import refactor_go_ed25519
    from .mutate_run import run_mutation_gate_cmd, GO_MUTANTS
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
    print(f"  ML-DSA-65 (FIPS 204): signed | SLH-DSA-SHA2-128f (FIPS 205): signed")
    print(f"  Anchor record: {out}")
    return 0

def _trust_args(argv):
    return [argv[i+1].lower() for i,a in enumerate(argv) if a=="--trust" and i+1<len(argv)]

def keygen_cmd(argv):
    """Create signing keys explicitly. Never overwrites existing keys."""
    from . import keystore
    from .signing import keygen as bundle_keygen
    from .reanchor import keygen as anchor_keygen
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
