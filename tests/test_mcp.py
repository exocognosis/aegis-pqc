"""`aegis mcp`: the MCP server exposes Aegis to an external coding agent without weakening verification."""
import json
import os
import shutil
import subprocess
import sys

import pytest

pytest.importorskip("mcp.server.mcpserver")
pytest.importorskip("jsonschema")
import anyio  # noqa: E402
from mcp.client.client import Client  # noqa: E402

from aegis.mcp_server import AegisTools, Budget, build_server  # noqa: E402
from test_remediate import FIX, make_diff  # noqa: E402

FLEET_TOOLS = {"aegis_fleet_status", "aegis_fleet_plan", "aegis_fleet_discover", "aegis_fleet_next",
               "aegis_fleet_claim"}
TOOLS = {"aegis_scan", "aegis_plan", "aegis_preflight", "aegis_context", "aegis_qualify_patch", "aegis_verify", "aegis_explain_hold",
         *FLEET_TOOLS}
# Argument names that would let an agent weaken the pipeline. None may exist on any tool.
FORBIDDEN = ("skip", "network", "scope", "override", "equivalent", "unsandboxed", "sandbox", "image", "budget",
             "attempts", "trust_any", "no_verify", "gate", "mutant", "rollout")
# The token fixture's reference patch is cutover-shaped: runs that replay it pin the server to cutover.
CUTOVER = {"sandbox": "none", "allow_unsandboxed": True, "rollout": "cutover"}


@pytest.fixture
def ws(tmp_path, monkeypatch, aegis_home):
    root = tmp_path / "ws"
    shutil.copytree(os.path.join(FIX, "token", "before"), root / "svc")
    monkeypatch.setenv("AEGIS_HOME", os.environ["AEGIS_HOME"])
    Budget(4).reset()
    return root


def call(tools, name, args):
    async def go():
        async with Client(build_server(tools)) as c:
            r = await c.call_tool(name, args)
            text = r.content[0].text if r.content else "{}"
            return json.loads(text)
    return anyio.run(go)


def list_tools(tools):
    async def go():
        async with Client(build_server(tools)) as c:
            return (await c.list_tools()).tools
    return anyio.run(go)


def test_tools_and_no_weakening_arguments(ws):
    tools = list_tools(AegisTools(str(ws), sandbox="none", allow_unsandboxed=True))
    assert {t.name for t in tools} == TOOLS
    for t in tools:
        schema = getattr(t, "inputSchema", None) or getattr(t, "input_schema", {})
        for arg in schema.get("properties", {}):
            assert not any(f in arg.lower() for f in FORBIDDEN), (t.name, arg)


@pytest.mark.parametrize("path", ["..", "../..", "/etc", "svc/../../x", "svc/\x00"])
def test_paths_must_stay_inside_the_workspace(ws, path):
    out = call(AegisTools(str(ws), sandbox="none", allow_unsandboxed=True), "aegis_scan", {"path": path})
    assert "error" in out and ("outside the workspace" in out["error"] or "invalid path" in out["error"])


def test_symlink_escape_is_rejected(ws, tmp_path):
    (tmp_path / "outside").mkdir()
    os.symlink(tmp_path / "outside", ws / "link")
    out = call(AegisTools(str(ws), sandbox="none", allow_unsandboxed=True), "aegis_scan", {"path": "link"})
    assert "outside the workspace" in out["error"]


def test_scan_summary_reports_files_not_scanned(ws):
    (ws / "svc" / "a.kt").write_text("x\n")
    out = call(AegisTools(str(ws), sandbox="none", allow_unsandboxed=True), "aegis_scan", {"path": "svc"})
    assert out["files_not_scanned"] == {"total": 1, "by_extension": {".kt": 1}}


def _item(tools):
    plan = call(tools, "aegis_plan", {"path": "svc"})
    (wi,) = [w for w in plan["work_items"] if w["eligible"]]
    return wi["work_item"]


def test_end_to_end_ship_signed_and_verifiable(ws, aegis_home):
    tools = AegisTools(str(ws), **CUTOVER)
    scan = call(tools, "aegis_scan", {"path": "svc"})
    assert scan["confirmed"] >= 1 and scan["sarif"].startswith(".aegis/mcp/")
    wi = _item(tools)
    ctx = call(tools, "aegis_context", {"path": "svc", "work_item": wi})
    assert ctx["files"] and ctx["patch_schema"]["required"] and ctx["attempts_used"] == 0
    # What a correct agent submits: the fixture's reference patch and reference tests (as in the qualification replay).
    exp = json.loads(open(os.path.join(FIX, "token", "expected.json")).read())
    # Cutover server setting: the fixture's cutover answer (after_clean/ + its tests), not the staged reference.
    diff, _ = make_diff(os.path.join(FIX, "token", "before"), os.path.join(FIX, "token", "after_clean"))
    tests = open(os.path.join(FIX, "token", "reference_tests_cutover.py")).read()
    res = call(tools, "aegis_qualify_patch", {
        "path": "svc", "work_item": wi, "diff": diff, "rationale": "hybrid Ed25519 + ML-DSA-65",
        "test_files": [{"path": exp.get("reference_tests_path", "tests/test_pqc_reference.py"), "content": tests}],
        "new_dependencies": [{"ecosystem": "pypi", "name": "pqcrypto", "version": "1.0.0"}],
        "key_material_changes": [{"kind": "new-keypair", "algorithm": "ML-DSA-65", "persisted_via": "constructor"}],
        "agent": "test-agent/1.0"})
    assert res["verdict"] == "SHIP", res
    assert res["mutation_gate"]["passed"] is True and res["attempt"] == 1 and not res["survivors"]
    v = call(tools, "aegis_verify", {"record": res["attestation"], "trusted": [aegis_home["bundle"]]})
    assert v["ok"] is True and v["verdict"] == "SHIP"
    rec = json.loads((ws / res["attestation"]).read_text())
    leaves = rec["inference"]
    assert leaves and all(x["provider"] == "mcp-agent" and x["model_requested"] == "test-agent/1.0" for x in leaves)
    bad = call(tools, "aegis_verify", {"record": res["attestation"], "trusted": ["00" * 32]})
    assert bad["ok"] is False
    assert call(tools, "aegis_verify", {"record": res["attestation"], "trusted": []})["ok"] is False


def test_bad_patch_returns_feedback_and_budget_runs_out(ws):
    tools = AegisTools(str(ws), sandbox="none", allow_unsandboxed=True, max_attempts=2)
    wi = _item(tools)
    args = {"path": "svc", "work_item": wi, "rationale": "x", "test_files": [],
            "diff": "--- a/token_service.py\n+++ b/token_service.py\n@@ -1,1 +1,1 @@\n-not in the file\n+x\n"}
    r1 = call(tools, "aegis_qualify_patch", args)
    assert r1["verdict"].startswith("HOLD") and "awaiting_answer" in r1["verdict"] and r1["feedback"]
    r2 = call(tools, "aegis_qualify_patch", args)
    assert r2["attempt"] == 2
    r3 = call(tools, "aegis_qualify_patch", args)
    assert r3["verdict"] == "HOLD - budget"


def test_unknown_work_item_is_an_error(ws):
    out = call(AegisTools(str(ws), sandbox="none", allow_unsandboxed=True), "aegis_context",
               {"path": "svc", "work_item": "wi-nope"})
    assert "unknown work item" in out["error"]


def test_stdio_server_keeps_stdout_clean(ws, aegis_home):
    """The real stdio entrypoint: the first stdout bytes are a JSON-RPC response, nothing else."""
    env = {**os.environ, "PYTHONPATH": os.path.join(os.path.dirname(__file__), "..")}
    p = subprocess.Popen([sys.executable, "-m", "aegis", "mcp", "--workspace", str(ws)], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "pytest", "version": "0"}}}
    try:
        p.stdin.write((json.dumps(init) + "\n").encode()); p.stdin.flush()
        line = p.stdout.readline()
        msg = json.loads(line)
        assert msg["id"] == 1 and "result" in msg and msg["result"]["serverInfo"]["name"] == "aegis-pqc"
    finally:
        p.kill(); p.wait(timeout=10)


def test_unsandboxed_needs_operator_opt_in(ws):
    from aegis.mcp_server import main
    assert main(["--workspace", str(ws), "--sandbox", "none"]) == 2


def _git_repo(root):
    shutil.copytree(os.path.join(FIX, "token", "before"), root)
    for c in (["init", "-q"], ["add", "-A"], ["-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "base"]):
        subprocess.run(["git", "-C", str(root), *c], check=True, capture_output=True)


def _reference(wi):
    exp = json.loads(open(os.path.join(FIX, "token", "expected.json")).read())
    # Cutover server setting: the fixture's cutover answer (after_clean/ + its tests), not the staged reference.
    diff, _ = make_diff(os.path.join(FIX, "token", "before"), os.path.join(FIX, "token", "after_clean"))
    tests = open(os.path.join(FIX, "token", "reference_tests_cutover.py")).read()
    return {"path": ".", "work_item": wi, "diff": diff, "rationale": "hybrid",
            "test_files": [{"path": exp.get("reference_tests_path", "tests/test_pqc_reference.py"), "content": tests}],
            "new_dependencies": [{"ecosystem": "pypi", "name": "pqcrypto", "version": "1.0.0"}]}


def test_workspace_is_the_repo_runs_do_not_leak_into_later_scans(tmp_path, aegis_home):
    root = tmp_path / "repo"; _git_repo(root)
    (root / ".gitignore").write_text(".aegis/\n")
    subprocess.run(["git", "-C", str(root), "add", ".gitignore"], check=True)
    subprocess.run(["git", "-C", str(root), "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "ign"],
                   check=True)
    Budget(4).reset()
    tools = AegisTools(str(root), **CUTOVER)
    before_plan = call(tools, "aegis_plan", {"path": "."})["work_items"]
    before_scan = call(tools, "aegis_scan", {"path": "."})["finding_count"]
    wi = [w for w in before_plan if w["eligible"]][0]["work_item"]
    assert call(tools, "aegis_qualify_patch", _reference(wi))["verdict"] == "SHIP"
    r2 = call(tools, "aegis_qualify_patch", _reference(wi))
    assert r2["verdict"] == "SHIP"
    tree = root / ".aegis" / "mcp" / "runs" / f"{wi}-02" / "tree"
    assert not (tree / ".aegis" / "mcp").exists()  # earlier runs are never copied into a run
    after = call(tools, "aegis_plan", {"path": "."})["work_items"]
    assert [w["work_item"] for w in after] == [w["work_item"] for w in before_plan]
    assert call(tools, "aegis_scan", {"path": "."})["finding_count"] == before_scan


def test_dirty_tree_holds_without_using_an_attempt(tmp_path, aegis_home):
    root = tmp_path / "repo"; _git_repo(root)
    Budget(4).reset()
    tools = AegisTools(str(root), sandbox="none", allow_unsandboxed=True)
    wi = [w for w in call(tools, "aegis_plan", {"path": "."})["work_items"] if w["eligible"]][0]["work_item"]
    tests_dir = root / "tests"
    victim = next(tests_dir.glob("test_*.py"))
    victim.write_text("def test_nothing():\n    assert True\n")  # an agent weakening the existing tests
    r = call(tools, "aegis_qualify_patch", _reference(wi))
    assert r["verdict"].startswith("HOLD - uncommitted changes") and r["attempt"] is None
    assert Budget(4).used(str(root), wi) == 0


def test_default_docker_runner_has_a_concrete_image(ws):
    r = AegisTools(str(ws))._runner()
    assert r.backend == "docker" and isinstance(r.image, str) and r.image


def test_verify_recomputes_hashes_from_the_record(ws, aegis_home):
    tools = AegisTools(str(ws), **CUTOVER)
    wi = _item(tools)
    args = _reference(wi); args["path"] = "svc"
    res = call(tools, "aegis_qualify_patch", args)
    assert res["verdict"] == "SHIP"
    rec_path = ws / res["attestation"]
    rec = json.loads(rec_path.read_text())
    ok = call(tools, "aegis_verify", {"record": res["attestation"], "trusted": [aegis_home["bundle"]]})
    assert ok["ok"] and ok["checks"]["merkle_root_matches"] is True
    rec["inventory"]["findings"] = rec["inventory"]["findings"][:-1]  # drop a finding: the evidence no longer matches
    (ws / "tampered.json").write_text(json.dumps(rec))
    bad = call(tools, "aegis_verify", {"record": "tampered.json", "trusted": [aegis_home["bundle"]]})
    assert bad["ok"] is False and bad["checks"]["inventory_hash_matches"] is False


def test_stdio_tool_calls_keep_stdout_pure_json_rpc(tmp_path, aegis_home):
    root = tmp_path / "repo"; _git_repo(root)
    env = {**os.environ, "PYTHONPATH": os.path.join(os.path.dirname(__file__), "..")}
    p = subprocess.Popen([sys.executable, "-m", "aegis", "mcp", "--workspace", str(root), "--sandbox", "none",
                          "--allow-unsandboxed"], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, env=env)

    def send(m):
        p.stdin.write((json.dumps(m) + "\n").encode()); p.stdin.flush()

    def recv(want_id):
        while True:
            line = p.stdout.readline()
            assert line, "server closed stdout"
            msg = json.loads(line)  # every stdout line must be JSON-RPC
            assert msg.get("jsonrpc") == "2.0"
            if msg.get("id") == want_id:
                return msg
    try:
        send({"jsonrpc": "2.0", "id": 1, "method": "initialize",
              "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}})
        recv(1)
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        send({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "aegis_scan", "arguments": {"path": "."}}})
        assert "result" in recv(2)
        send({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "aegis_plan", "arguments": {"path": "."}}})
        plan = json.loads(recv(3)["result"]["content"][0]["text"])
        wi = [w for w in plan["work_items"] if w["eligible"]][0]["work_item"]
        send({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
              "params": {"name": "aegis_qualify_patch", "arguments": _reference(wi)}})
        res = json.loads(recv(4)["result"]["content"][0]["text"])
        assert res["verdict"] in ("SHIP",) or res["verdict"].startswith("HOLD"), res
    finally:
        p.kill(); p.wait(timeout=10)


@pytest.mark.parametrize("rollout", ["cutover", "staged"])
def test_server_rollout_setting_reaches_the_orchestrator(ws, monkeypatch, rollout):
    """The rollout strategy is server configuration: it reaches every Orchestrator the server builds."""
    from aegis.remediate.orchestrator import Orchestrator
    seen, init = [], Orchestrator.__init__

    def spy(self, *a, **k):
        init(self, *a, **k)
        seen.append(self.rollout)
    monkeypatch.setattr(Orchestrator, "__init__", spy)
    tools = AegisTools(str(ws), sandbox="none", allow_unsandboxed=True, rollout=rollout)
    args = _reference(_item(tools)); args["path"] = "svc"
    call(tools, "aegis_qualify_patch", args)
    assert seen == [rollout]


def test_server_rollout_setting_is_validated():
    from aegis.mcp_server import main
    with pytest.raises(ValueError, match="rollout must be one of"):
        AegisTools(".", rollout="hybrid")
    with pytest.raises(SystemExit):
        main(["--rollout", "hybrid"])


def test_mcp_task_includes_rollout(ws):
    """Staged items hand the agent PatchRequest.rollout and the staged instructions; cutover items are unchanged."""
    from aegis.inference.port import SYSTEM_PROMPTS_STAGED
    st = AegisTools(str(ws), sandbox="none", allow_unsandboxed=True, rollout="staged")
    ctx = call(st, "aegis_context", {"path": "svc", "work_item": _item(st)})
    r = ctx["rollout"]
    assert r["strategy"] == "staged" and r["helper_path"].endswith("aegis_pqc_rollout.py") and "rollout" in r["import_line"]
    assert ctx["instructions"] == SYSTEM_PROMPTS_STAGED
    assert not os.path.exists(ws / "svc" / r["helper_path"])  # describing the helper installs nothing
    cu = AegisTools(str(ws), **CUTOVER)
    ctx = call(cu, "aegis_context", {"path": "svc", "work_item": _item(cu)})
    assert "rollout" not in ctx and "instructions" not in ctx


def test_mcp_tool_args_cannot_select_cutover(ws):
    for t in list_tools(AegisTools(str(ws), sandbox="none", allow_unsandboxed=True)):
        assert "rollout" not in json.dumps(t.input_schema)
    st = AegisTools(str(ws), sandbox="none", allow_unsandboxed=True, rollout="staged")
    wi = _item(st)
    try:
        ctx = call(st, "aegis_context", {"path": "svc", "work_item": wi, "rollout": "cutover"})
    except Exception:
        return  # rejected as an unknown argument
    assert ctx.get("rollout", {}).get("strategy") == "staged" or "error" in ctx


def test_mcp_staged_patch_bypassing_the_helper_holds(ws):
    """An agent's cutover-shaped patch on a staged server hits the same rollout shape check as a model's."""
    tools = AegisTools(str(ws), sandbox="none", allow_unsandboxed=True, rollout="staged")
    args = _reference(_item(tools)); args["path"] = "svc"
    res = call(tools, "aegis_qualify_patch", args)
    assert res["verdict"] != "SHIP" and "rollout shape:" in res["verdict"], res
    assert res["escalation"]["hold_kind"] == call(tools, "aegis_explain_hold", {"verdict": res["verdict"]})["kind"]
    assert res["escalation"]["file"].endswith("escalations.jsonl") and len(res["escalation"]["run_record_sha3"]) == 64
    assert res["run_record_signature"] in ("SIGNED",) or res["run_record_signature"].startswith("UNSIGNED - ")


# ------------------------------------------------------------------ fleet tools (Task 10)
OPERATOR_WORDS = ("confirm", "edge", "key", "override", "trust", "operator", "ack", "repin", "pin")


@pytest.fixture
def fleet_ws(tmp_path, monkeypatch):
    from aegis import signing
    from aegis.fleet import cli as fc
    from aegis.fleet import operator_key as ok
    from aegis.fleet.forge import FakeForge
    from test_fleet_cli import _manifest
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("AEGIS_HOME", str(home))
    writer = signing.keygen()
    monkeypatch.setattr(ok, "_prompt", lambda label: "correct horse battery")
    operator = ok.keygen()
    root = tmp_path / "fws"
    root.mkdir()
    _manifest(root / "aegis-fleet.toml", writer, operator)
    assert fc.main(["init", "--manifest", str(root / "aegis-fleet.toml"), "--fleet-dir", str(root / ".aegis-fleet")]) == 0
    monkeypatch.setattr(fc, "_forge", lambda: FakeForge(str(tmp_path / "forge")))

    def refuse(label):
        raise ok.OperatorKeyError("no interactive terminal")
    monkeypatch.setattr(ok, "_prompt", refuse)
    return root


def _ft(root, **kw):
    return AegisTools(str(root), sandbox="none", allow_unsandboxed=True, **kw)


def test_fleet_tools_exist(fleet_ws):
    assert FLEET_TOOLS <= {t.name for t in list_tools(_ft(fleet_ws))}


def test_no_operator_tools_in_schema(fleet_ws):
    # names: every tool; arguments: every fleet tool takes none (existing tools legitimately have e.g. key_material_changes)
    for t in list_tools(_ft(fleet_ws)):
        assert not any(w in t.name.lower() for w in OPERATOR_WORDS), t.name
        if t.name in FLEET_TOOLS:
            schema = getattr(t, "inputSchema", None) or getattr(t, "input_schema", {})
            assert not schema.get("properties"), t.name


def test_fleet_status_and_plan(fleet_ws):
    st = call(_ft(fleet_ws), "aegis_fleet_status", {})
    assert st["fleet"] == "f" and {s["id"] for s in st["services"]} == {"sig", "ver"}
    pl = call(_ft(fleet_ws), "aegis_fleet_plan", {})
    assert pl["actions"] and pl["truncated"] is False


def test_fleet_plan_truncates(fleet_ws, monkeypatch):
    import aegis.mcp_server as m
    monkeypatch.setattr(m, "FLEET_LIST_CAP", 1)
    pl = call(_ft(fleet_ws), "aegis_fleet_plan", {})
    assert len(pl["actions"]) == 1 and pl["truncated"] is True and pl["total"] > 1


def test_fleet_next_dry_run_without_server_flag(fleet_ws):
    out = call(_ft(fleet_ws), "aegis_fleet_next", {})
    assert out["dry_run"] is True and out["results"]
    assert all(r.get("dry_run") for r in out["results"])


def test_fleet_next_args_cannot_enable_execute(fleet_ws):
    out = call(_ft(fleet_ws), "aegis_fleet_next", {"execute": True, "dry_run": False})
    assert out["dry_run"] is True and all(r.get("dry_run") for r in out["results"])


def test_fleet_execute_flag_is_server_side(fleet_ws, monkeypatch):
    import aegis.fleet.executor as ex
    seen = {}
    monkeypatch.setattr(ex, "execute", lambda *a, **k: seen.update(k) or [])
    out = call(_ft(fleet_ws, fleet_execute=True), "aegis_fleet_next", {})
    assert out["dry_run"] is False and seen["dry_run"] is False
    assert seen["actor"].endswith("/mcp")


def test_fleet_discover_writes_only_suggestions(fleet_ws, monkeypatch):
    import aegis.fleet.discover as d
    monkeypatch.setattr(d, "suggest", lambda fleet, checkouts, st: [
        {"verifier": "sig", "signer": "ver", "evidence": ["x"]}])
    monkeypatch.setattr("aegis.fleet.executor.Checkout", lambda svc, path: type("C", (), {"path": path})())
    out = call(_ft(fleet_ws), "aegis_fleet_discover", {})
    assert out["suggestions"][0]["verifier"] == "sig" and out["recorded"] == 1
    from aegis.fleet.ledger import Ledger
    from aegis.fleet.manifest import load
    es = Ledger(str(fleet_ws / ".aegis-fleet"), load(str(fleet_ws / "aegis-fleet.toml"))).entries()
    assert [e["kind"] for e in es[1:]] == ["edge_suggested"] and es[1]["actor"].endswith("/mcp")


def test_fleet_tools_return_structured_errors(fleet_ws):
    led = fleet_ws / ".aegis-fleet" / "fleet-state.json"
    led.write_text(led.read_text().replace("genesis", "genesiX", 1))
    for name in FLEET_TOOLS:
        out = call(_ft(fleet_ws), name, {})
        assert "error" in out and out["error_kind"] == "ledger", name
    os.remove(fleet_ws / "aegis-fleet.toml")
    out = call(_ft(fleet_ws), "aegis_fleet_status", {})
    assert "error" in out


def test_mcp_cannot_write_operator_kind(fleet_ws):
    from aegis.fleet import operator_key as ok
    from aegis.fleet.ledger import Ledger
    from aegis.fleet.manifest import load
    led = Ledger(str(fleet_ws / ".aegis-fleet"), load(str(fleet_ws / "aegis-fleet.toml")))
    with pytest.raises(ok.OperatorKeyError):
        led.append("mode_confirmed", {"service": "sig"}, "t/mcp")
    assert len(led.entries()) == 1
    import inspect
    import aegis.mcp_server as m
    src = inspect.getsource(m)
    for word in ("mode_confirmed", "edge_confirmed", "edge_rejected", "key_collected", "operator_key", "executor.confirm",
                 "executor.override", "edge_accept", "add_key", "trust_update", "graph_ack", "repin"):
        assert word not in src, word


# ------------------------------------------------------------------ fleet review fixes
@pytest.mark.parametrize("kw", [{"manifest": "/etc/passwd"}, {"manifest": "../aegis-fleet.toml"},
                                {"fleet_dir": "/tmp/x"}, {"fleet_dir": "../fd"}])
def test_fleet_paths_must_stay_inside_workspace(fleet_ws, kw):
    from aegis.mcp_server import WorkspaceError
    with pytest.raises(WorkspaceError, match="outside the workspace"):
        _ft(fleet_ws, **kw)


def test_fleet_dir_symlink_escape_refused(fleet_ws, tmp_path):
    (tmp_path / "elsewhere").mkdir()
    os.symlink(tmp_path / "elsewhere", fleet_ws / "linked")
    from aegis.mcp_server import WorkspaceError
    with pytest.raises(WorkspaceError, match="outside the workspace"):
        _ft(fleet_ws, fleet_dir="linked")


def test_main_refuses_escaping_fleet_path(fleet_ws, capsys):
    from aegis.mcp_server import main
    assert main(["--workspace", str(fleet_ws), "--sandbox", "none", "--allow-unsandboxed",
                 "--fleet-dir", "/tmp/x"]) == 2
    assert "outside the workspace" in capsys.readouterr().err


def test_fleet_next_pull_requests_truncated_flag(fleet_ws):
    out = call(_ft(fleet_ws), "aegis_fleet_next", {})
    assert out["pull_requests_truncated"] is False


def test_provider_flags_reach_port_factory(fleet_ws, monkeypatch):
    import aegis.cli as ac
    import aegis.fleet.executor as ex
    seen = {}

    def fake_execute(fleet, led, forge, actions, *, port, **k):
        port("sig")
        return []
    monkeypatch.setattr(ex, "execute", fake_execute)
    monkeypatch.setattr(ac, "_make_port", lambda a: seen.update(vars(a)))
    prov = {"provider": "openai-compat", "model": "m1", "base_url": "http://h", "region": "r", "project": "p"}
    call(_ft(fleet_ws, fleet_execute=True, provider=prov), "aegis_fleet_next", {})
    assert {k: seen[k] for k in prov} == prov


def test_fleet_next_charges_a_cumulative_budget_per_service(fleet_ws, monkeypatch):
    import aegis.cli as ac
    import aegis.fleet.executor as ex
    from aegis.mcp_server import Budget
    built, outcomes = [], []

    def fake_execute(fleet, led, forge, actions, *, port, **k):
        try:
            port("sig")
            outcomes.append("ran")
        except ex.PortRefused as err:
            outcomes.append(str(err))
        return []
    monkeypatch.setattr(ex, "execute", fake_execute)
    monkeypatch.setattr(ac, "_make_port", lambda a: built.append(1))
    tools = _ft(fleet_ws, fleet_execute=True, max_attempts=2)
    for _ in range(3):
        call(tools, "aegis_fleet_next", {})
    assert outcomes[:2] == ["ran", "ran"] and "2 model runs used for sig" in outcomes[2] and len(built) == 2
    b = Budget(2)
    assert b.used_key(b.fleet_key("/nonexistent/sig.git", "sig")) == 2
    b.reset()
    call(tools, "aegis_fleet_next", {})
    assert outcomes[3] == "ran"


def test_missing_signer_holds_before_the_gate_without_using_an_attempt(ws, monkeypatch, tmp_path):
    """A gated run whose bundle cannot be signed is wasted: the signer is checked before any attempt is spent."""
    empty = tmp_path / "no-key-home"; empty.mkdir()
    monkeypatch.setenv("AEGIS_HOME", str(empty))  # no aegis.key.json here
    Budget(4).reset()
    tools = AegisTools(str(ws), **CUTOVER)
    wi = [w for w in call(tools, "aegis_plan", {"path": "svc"})["work_items"] if w["eligible"]][0]["work_item"]
    r = call(tools, "aegis_qualify_patch", {**_reference(wi), "path": "svc"})
    assert r["verdict"].startswith("HOLD - signer unavailable") and "keygen" in r["verdict"]
    assert r["attempt"] is None and Budget(4).used(str(ws / "svc"), wi) == 0
    assert call(tools, "aegis_explain_hold", {"verdict": r["verdict"]})["kind"] == "signing"
    assert r["escalation"]["hold_kind"] == "signing"


def test_signer_ready_names_the_fix(aegis_home, monkeypatch, tmp_path):
    from aegis import signing
    assert signing.signer_ready() is None
    monkeypatch.setenv("AEGIS_SIGNER", "kms")
    monkeypatch.delenv("AEGIS_KMS_KEY_ID", raising=False)
    assert "AEGIS_KMS_KEY_ID" in signing.signer_ready()
    monkeypatch.delenv("AEGIS_SIGNER")
    monkeypatch.setenv("AEGIS_HOME", str(tmp_path))
    assert "keygen" in signing.signer_ready()


# ------------------------------------------------------------------ fleet claims (fleet claim design)
@pytest.fixture
def claim_ws(tmp_path, monkeypatch):
    from aegis import signing
    from aegis.fleet import cli as fc
    from aegis.fleet import operator_key as ok
    from aegis.fleet.forge import FakeForge
    from test_fleet_cli import _manifest
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("AEGIS_HOME", str(home))
    Budget(4).reset()
    writer = signing.keygen()
    monkeypatch.setattr(ok, "_prompt", lambda label: "correct horse battery")
    operator = ok.keygen()
    src = tmp_path / "src" / "tok"
    _git_repo(src)
    root = tmp_path / "cws"
    root.mkdir()
    svc = f'[[service]]\nid = "tok"\nrepo = "{src}"\nlanguage = "Python"\nroles = ["verifier"]\n'
    _manifest(root / "aegis-fleet.toml", writer, operator, services=svc)
    assert fc.main(["init", "--manifest", str(root / "aegis-fleet.toml"), "--fleet-dir", str(root / ".aegis-fleet")]) == 0
    monkeypatch.setattr(fc, "_forge", lambda: FakeForge(str(tmp_path / "forge")))
    return root, src


def _claim_tools(root, **kw):
    return AegisTools(str(root), **{**CUTOVER, **kw})


def _weak(wi, path):
    sub = _reference(wi)
    sub["path"] = path
    sub["test_files"] = [{"path": "tests/test_weak_pqc.py", "content": "def test_nothing():\n    assert True\n"}]
    return sub


def _kinds(root):
    doc = json.loads((root / ".aegis-fleet" / "fleet-state.json").read_text())
    return [e["kind"] for e in (doc["entries"] if isinstance(doc, dict) else doc)]


def test_fleet_claim_tool_takes_no_arguments(claim_ws):
    t = next(t for t in list_tools(_claim_tools(claim_ws[0])) if t.name == "aegis_fleet_claim")
    schema = getattr(t, "inputSchema", None) or getattr(t, "input_schema", {})
    assert not schema.get("properties")


def test_claim_then_reference_ship_is_recorded(claim_ws):
    root, _ = claim_ws
    tools = _claim_tools(root)
    c = call(tools, "aegis_fleet_claim", {})
    assert c["service"] == "tok" and c["items"], c
    for i, it in enumerate(c["items"]):
        sub = _reference(it["id"])
        sub["path"] = c["path"]
        res = call(tools, "aegis_qualify_patch", sub)
        assert res["verdict"] == "SHIP", res
        assert res["fleet"]["recorded"] is True and res["attempt_used"] is True
        assert res["fleet"]["claim_ended"] is (i == len(c["items"]) - 1)
    assert "item_result" in _kinds(root) and _kinds(root)[-1] == "code_shipped"
    assert call(tools, "aegis_fleet_claim", {})["claim"] is None


def test_retry_hold_not_recorded(claim_ws):
    root, _ = claim_ws
    tools = _claim_tools(root)
    c = call(tools, "aegis_fleet_claim", {})
    res = call(tools, "aegis_qualify_patch", _weak(c["items"][0]["id"], c["path"]))
    assert res["verdict"] != "SHIP" and res["attempt"] == 1, res
    assert res["fleet"]["recorded"] is False
    assert call(tools, "aegis_fleet_claim", {})["claim_id"] == c["claim_id"]


def test_claim_budget_fresh_per_claim(claim_ws):
    root, src = claim_ws
    tools = _claim_tools(root, max_attempts=2)
    c = call(tools, "aegis_fleet_claim", {})
    wi = c["items"][0]["id"]
    for n in (1, 2):
        res = call(tools, "aegis_qualify_patch", _weak(wi, c["path"]))
        assert res["attempt"] == n, res
    assert res["fleet"]["recorded"] is True
    if len(c["items"]) > 1:
        pytest.skip("fixture has more than one item")
    assert _kinds(root)[-1] == "hold"
    (src / "NOTES.md").write_text("moved\n")
    subprocess.run(["git", "-C", str(src), "add", "NOTES.md"], check=True)
    subprocess.run(["git", "-C", str(src), "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qm", "m"],
                   check=True)
    c2 = call(tools, "aegis_fleet_claim", {})
    assert c2["claim_id"] != c["claim_id"], c2
    assert call(tools, "aegis_qualify_patch", _weak(wi, c2["path"]))["attempt"] == 1


def test_expired_claim_not_recorded(claim_ws):
    root, _ = claim_ws
    tools = _claim_tools(root, claim_ttl=0)
    c = call(tools, "aegis_fleet_claim", {})
    sub = _reference(c["items"][0]["id"])
    sub["path"] = c["path"]
    res = call(tools, "aegis_qualify_patch", sub)
    assert res["verdict"] == "SHIP" and res["fleet"]["recorded"] is False
    assert "expired" in res["fleet"]["reason"]


def test_qualify_outside_claim_has_no_fleet_field(ws):
    tools = AegisTools(str(ws), **CUTOVER)
    wi = [w for w in call(tools, "aegis_plan", {"path": "svc"})["work_items"] if w["eligible"]][0]["work_item"]
    sub = _reference(wi)
    sub["path"] = "svc"
    assert "fleet" not in call(tools, "aegis_qualify_patch", sub)


def test_dirty_claim_checkout_not_recorded(claim_ws):
    root, _ = claim_ws
    tools = _claim_tools(root)
    c = call(tools, "aegis_fleet_claim", {})
    victim = next((root / c["path"] / "tests").glob("test_*.py"))
    victim.write_text("def test_nothing():\n    assert True\n")
    sub = _reference(c["items"][0]["id"])
    sub["path"] = c["path"]
    res = call(tools, "aegis_qualify_patch", sub)
    assert res["attempt"] is None and res["fleet"]["recorded"] is False, res
    st = call(tools, "aegis_fleet_status", {})
    assert [x["claim_id"] for x in st["claims"]] == [c["claim_id"]]


def test_fleet_status_shows_claim(claim_ws):
    root, _ = claim_ws
    tools = _claim_tools(root)
    c = call(tools, "aegis_fleet_claim", {})
    st = call(tools, "aegis_fleet_status", {})
    [cl] = st["claims"]
    assert cl["claim_id"] == c["claim_id"] and cl["items"] == [i["id"] for i in c["items"]]


def test_second_server_cannot_claim(claim_ws):
    root, _ = claim_ws
    a, b = _claim_tools(root), _claim_tools(root)
    assert "claim_id" in call(a, "aegis_fleet_claim", {})
    assert call(b, "aegis_fleet_claim", {})["error_kind"] == "claim"


def test_commit_in_claim_checkout_not_recorded(claim_ws):
    root, _ = claim_ws
    tools = _claim_tools(root)
    c = call(tools, "aegis_fleet_claim", {})
    co = root / c["path"]
    victim = next((co / "tests").glob("test_*.py"))
    victim.write_text("def test_nothing():\n    assert True\n")
    subprocess.run(["git", "-C", str(co), "-c", "user.email=t@t", "-c", "user.name=t", "commit", "-qam", "weaken"],
                   check=True)
    sub = _reference(c["items"][0]["id"])
    sub["path"] = c["path"]
    res = call(tools, "aegis_qualify_patch", sub)
    assert res["attempt"] is None and res["fleet"]["recorded"] is False, res
    assert "head" in res["verdict"]
    assert "item_result" not in _kinds(root)


def test_foreign_server_cannot_record(claim_ws):
    root, _ = claim_ws
    a, b = _claim_tools(root), _claim_tools(root)
    c = call(a, "aegis_fleet_claim", {})
    sub = _reference(c["items"][0]["id"])
    sub["path"] = c["path"]
    res = call(b, "aegis_qualify_patch", sub)
    assert res["fleet"]["recorded"] is False and "holder" in res["fleet"]["reason"]
    assert "item_result" not in _kinds(root)


def test_record_failure_keeps_verdict(claim_ws, monkeypatch):
    from aegis.fleet import claim as C

    def boom(*a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(C, "record", boom)
    root, _ = claim_ws
    tools = _claim_tools(root)
    c = call(tools, "aegis_fleet_claim", {})
    sub = _reference(c["items"][0]["id"])
    sub["path"] = c["path"]
    res = call(tools, "aegis_qualify_patch", sub)
    assert res["verdict"] == "SHIP" and res["fleet"]["recorded"] is False and "disk full" in res["fleet"]["reason"]
