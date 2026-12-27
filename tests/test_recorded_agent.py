import json

import pytest

from aegis.inference.adapters import RecordedAgentAdapter
from aegis.inference.port import CodeFile, PatchRequest, PortError
from aegis.remediate.agent_loop import AgentLoopPort, LoopBudgets

DIFF = "--- a/auth/signer.py\n+++ b/auth/signer.py\n@@ -1 +1 @@\n-old\n+new\n"
VALID_PATCH = {"work_item": "wi-1", "diff": DIFF, "touches": ["auth/signer.py"], "new_dependencies": [],
               "key_material_changes": [{"kind": "new-keypair", "algorithm": "ML-DSA-65", "persisted_via": "KeyStore"}],
               "api_preserved": True, "rationale": "hybrid signer"}
READ = {"name": "read_file_range", "arguments": {"path": "auth/signer.py"}}


@pytest.fixture
def tree(tmp_path):
    (tmp_path / "auth").mkdir()
    (tmp_path / "auth/signer.py").write_text("def sign():\n    return 1\n")
    return tmp_path


@pytest.fixture
def req():
    return PatchRequest(work_item="wi-1", task="Migrate signing", policy="ED25519 -> HYBRID-ED25519-MLDSA65",
                        files=(CodeFile("auth/signer.py", "def sign(): ..."),), allowed_paths=("auth/",),
                        allowed_dependencies=())


def script(mode, read_sha=None):
    first = dict(READ)
    if read_sha:
        first["expect_result_sha3"] = read_sha
    submit = {"name": "submit_patch", "arguments": VALID_PATCH}
    if mode == "native":
        return [{"tool_calls": [first], "stop": "tool_use", "usage": {"input_tokens": 3}},
                {"tool_calls": [submit], "stop": "tool_use"}]
    return [{"text": json.dumps({"tool": first["name"], "arguments": first["arguments"]}),
             "tool_calls": [first], "stop": "complete"},
            {"text": json.dumps({"tool": "submit_patch", "arguments": VALID_PATCH}), "tool_calls": [submit],
             "stop": "complete"}]


def run(adapter, tree, req, mode):
    port = AgentLoopPort(adapter, tool_mode=mode)
    port.bind_tree(str(tree))
    return port.propose_patch(req)


def record_hash(tree, req, mode):
    inf = run(RecordedAgentAdapter(script(mode)), tree, req, mode)
    return inf.leaves[0]["tool_calls"][0]["result_sha3"]


@pytest.mark.parametrize("mode", ["native", "json"])
def test_replay_succeeds_when_hashes_match(tree, req, mode):
    sha = record_hash(tree, req, mode)
    inf = run(RecordedAgentAdapter(script(mode, sha)), tree, req, mode)
    assert inf.value["diff"] == DIFF
    assert not any(isinstance(v, float) for v in inf.meta.usage.values())


@pytest.mark.parametrize("mode", ["native", "json"])
@pytest.mark.parametrize("limit", [2, 3, 50])
def test_a_transcript_replays_under_any_turn_limit(tree, req, mode, limit):
    port = AgentLoopPort(RecordedAgentAdapter(script(mode, record_hash(tree, req, mode))), LoopBudgets(max_turns=limit),
                         tool_mode=mode)
    port.bind_tree(str(tree))
    assert port.propose_patch(req).value["diff"] == DIFF


@pytest.mark.parametrize("mode", ["native", "json"])
def test_tree_file_differs_is_divergence(tree, req, mode):
    sha = record_hash(tree, req, mode)
    (tree / "auth/signer.py").write_text("def sign():\n    return 2\n")
    with pytest.raises(PortError) as ei:
        run(RecordedAgentAdapter(script(mode, sha)), tree, req, mode)
    assert ei.value.kind == "replay_divergence" and "read_file_range result differs at turn 0" in ei.value.detail


@pytest.mark.parametrize("mode", ["native", "json"])
def test_exhausted_script_is_divergence(tree, req, mode):
    with pytest.raises(PortError) as ei:
        run(RecordedAgentAdapter(script(mode)[:1]), tree, req, mode)
    assert ei.value.kind == "replay_divergence" and "transcript exhausted" in ei.value.detail


def test_missing_result_is_divergence():
    a = RecordedAgentAdapter([{"tool_calls": [dict(READ, expect_result_sha3="x")]}, {"tool_calls": []}])
    a.converse("s", [{"role": "user", "content": "u"}], None, "low")
    msgs = [{"role": "user", "content": "u"}, {"role": "assistant", "content": "", "tool_calls": []}]
    with pytest.raises(PortError) as ei:
        a.converse("s", msgs, None, "low")
    assert ei.value.kind == "replay_divergence"


def test_unchecked_calls_and_ids():
    a = RecordedAgentAdapter([{"tool_calls": [READ, READ]}, {"text": "done"}])
    t = a.converse("s", [{"role": "user", "content": "u"}], None, "low")
    assert [c.id for c in t.tool_calls] == ["rec-0-0", "rec-0-1"] and t.stop == "tool_use"
    assert a.supports_tools and a.describe().provider == "recorded"
    assert a.converse("s", [{"role": "assistant", "content": ""}], None, "low").stop == "complete"


def test_from_file_round_trip(tmp_path):
    p = tmp_path / "t.json"
    p.write_text(json.dumps({"model": "m-x", "turns": [{"text": "hi", "usage": {"input_tokens": 2}}]}))
    a = RecordedAgentAdapter.from_file(str(p))
    assert a.describe().model_requested == "m-x"
    t = a.converse("s", [], None, "low")
    assert t.text == "hi" and t.usage == {"input_tokens": 2} and t.stop == "complete"


@pytest.mark.parametrize("doc", ["[]", '{"model": "m"}', '{"model": 1, "turns": []}', '{"model": "m", "turns": [1]}',
                                 '{"model": "m", "turns": [{"tool_calls": [{"name": "x"}]}]}', "not json",
                                 '{"model": "m", "turns": [{"usage": {"a": 1.5}}]}'])
def test_from_file_rejects_malformed(tmp_path, doc):
    p = tmp_path / "t.json"
    p.write_text(doc)
    with pytest.raises(ValueError):
        RecordedAgentAdapter.from_file(str(p))
