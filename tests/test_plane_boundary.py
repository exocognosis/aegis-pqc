"""Plane boundary (ADR 0001): Python modules designated Deterministic Core (C), deterministic reference (C-py) or
network-optional (N) must never import -- directly or transitively -- the Advisory Plane (LLM inference, agent loop,
MCP server). The import graph is read statically with `ast`, so a lazy import inside a function counts too."""
import ast
import os

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PKG = os.path.join(ROOT, "aegis")
ADVISORY_SEEDS = ("aegis.inference", "aegis.mcp_server", "anthropic", "openai", "mcp")

DETERMINISTIC = """
aegis.rules aegis.scanner aegis.mapper aegis.ast_scan aegis.ts_detect aegis.deps aegis.noncode aegis.callgraph
aegis.context aegis.findings aegis.suppress aegis.holds aegis.escalation aegis.levels aegis.standards aegis.pqc_api
aegis.size_budget aegis.tls_budget aegis.tls_config aegis.cbom aegis.sarif aegis.dashboard aegis.dsse aegis.attest
aegis.runrecord aegis.reanchor aegis.reanchor_artifact aegis.signing aegis.keystore aegis.kms_signer aegis.rekor
aegis.rfc3161 aegis.sig_templates aegis.hybrid_template aegis.kex_template aegis.go_template aegis.rs_template
aegis.providers aegis.refactor aegis.refactor_go aegis.refactor_kex aegis.refactor_rs aegis.mutate_run aegis.fuzz
aegis.scanner_bench aegis.planner aegis.remediate.patch aegis.remediate.rule_first aegis.remediate.rescan
aegis.remediate.eligibility aegis.remediate.workitems aegis.remediate.wire_contract aegis.remediate.rollout_shape
aegis.remediate.mutants aegis.remediate.mutants_ts aegis.fleet.config_edit aegis.fleet.discover aegis.fleet.forge
aegis.fleet.operator_key aegis.fleet.state aegis.mode_equivalence aegis.system_gates aegis.taint_sinks aegis.kex_usage
aegis.candidate aegis.tls_template aegis.remediate.treeutil aegis.remediate.tls_rust aegis.remediate.tls_run
aegis.rust_kex aegis.rs_kex_template aegis.remediate.kex_patch
""".split()


def _module_name(path):
    rel = os.path.relpath(path, ROOT)[:-3].replace(os.sep, ".")
    return rel[: -len(".__init__")] if rel.endswith(".__init__") else rel


def _graph():
    graph = {}
    for dirpath, _, files in os.walk(PKG):
        for fn in files:
            if not fn.endswith(".py"):
                continue
            path = os.path.join(dirpath, fn)
            mod = _module_name(path)
            pkg_parts = mod.split(".") if fn == "__init__.py" else mod.split(".")[:-1]
            imps = set()
            for node in ast.walk(ast.parse(open(path, encoding="utf-8").read())):
                if isinstance(node, ast.Import):
                    imps.update(a.name for a in node.names)
                elif isinstance(node, ast.ImportFrom):
                    base = node.module or ""
                    if node.level:
                        parts = pkg_parts[: len(pkg_parts) - node.level + 1]
                        base = ".".join(parts + ([base] if base else []))
                    imps.add(base)
                    imps.update(f"{base}.{a.name}" for a in node.names)
            graph[mod] = imps
    return graph


def _advisory(graph):
    tainted = {m for m, imps in graph.items()
               if m.startswith("aegis.inference") or any(i.startswith(ADVISORY_SEEDS) for i in imps)}
    changed = True
    while changed:
        changed = False
        for m, imps in graph.items():
            if m not in tainted and imps & tainted:
                tainted.add(m)
                changed = True
    return tainted


def test_designated_modules_exist():
    graph = _graph()
    missing = [m for m in DETERMINISTIC if m not in graph]
    assert not missing, f"update DETERMINISTIC in this test and ADR 0001 section 4: {missing}"


def test_deterministic_modules_never_reach_the_advisory_plane():
    graph = _graph()
    leaked = sorted(set(DETERMINISTIC) & _advisory(graph))
    assert not leaked, f"deterministic modules importing the Advisory Plane (ADR 0001): {leaked}"


def test_advisory_plane_is_detected():
    # Guard the guard: the walk must actually find the known advisory modules.
    adv = _advisory(_graph())
    assert {"aegis.inference.port", "aegis.remediate.agent_loop", "aegis.mcp_server"} <= adv
