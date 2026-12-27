import json
from dataclasses import replace

import pytest

from aegis.inference.port import AgentTurn, CodeFile, ModelDescriptor, PatchRequest, PortError, ToolCall
from aegis.inference.schemas import validate
from aegis.remediate.agent_loop import AgentLoopPort, LoopBudgets

DIFF = "--- a/auth/signer.py\n+++ b/auth/signer.py\n@@ -1 +1 @@\n-old\n+new\n"
VALID_PATCH = {"work_item": "wi-1", "diff": DIFF, "touches": ["auth/signer.py"], "new_dependencies": [],
               "key_material_changes": [{"kind": "new-keypair", "algorithm": "ML-DSA-65", "persisted_via": "KeyStore"}],
               "api_preserved": True, "rationale": "hybrid signer"}


def call(name, **args):
    return ToolCall(id=f"c-{name}", name=name, arguments=args)


def turn(*calls, text="", usage=None, stop=None):
    return AgentTurn(text=text, tool_calls=tuple(calls), stop=stop or ("tool_use" if calls else "complete"),
                     usage=usage or {}, model_answered="m-1")


class FakeAdapter:
    supports_tools = True

    def __init__(self, turns):
        self.turns, self.seen, self.tools_seen = list(turns), [], []

    def describe(self):
        return ModelDescriptor("fake", "m-1", "fake-1")

    def converse(self, system, messages, tools, effort):
        self.seen.append(list(messages))
        self.tools_seen.append(tools)
        return self.turns.pop(0)


@pytest.fixture
def tree(tmp_path):
    (tmp_path / "auth").mkdir()
    (tmp_path / "auth/signer.py").write_text("def sign():\n    return 1\n")
    return tmp_path


@pytest.fixture
def patch_req():
    return PatchRequest(work_item="wi-1", task="Migrate signing", policy="ED25519 -> HYBRID-ED25519-MLDSA65",
                        files=(CodeFile("auth/signer.py", "def sign(): ..."),), allowed_paths=("auth/",),
                        allowed_dependencies=())


def test_valid_patch_fixture():
    assert validate("propose_patch", VALID_PATCH) == []


def test_explore_then_submit_returns_proposal_and_leaves(tree, patch_req):
    port = AgentLoopPort(FakeAdapter([turn(call("read_file_range", path="auth/signer.py")),
                                      turn(call("submit_patch", **VALID_PATCH))]))
    port.bind_tree(str(tree))
    inf = port.propose_patch(patch_req)
    assert inf.value["diff"] == VALID_PATCH["diff"]
    assert [l["turn"] for l in inf.leaves] == [1, 2] and all(l["op"] == "agent_turn" for l in inf.leaves)
    assert not any(isinstance(v, float) for l in inf.leaves for v in l.values())
    assert inf.leaves[0]["tool_calls"][0]["name"] == "read_file_range"
    assert port.describe().adapter_version == "fake-1+agent-loop-1"


def test_feedback_continues_same_conversation(tree, patch_req):
    fake = FakeAdapter([turn(call("submit_patch", **VALID_PATCH)), turn(call("submit_patch", **VALID_PATCH))])
    port = AgentLoopPort(fake)
    port.bind_tree(str(tree))
    port.propose_patch(patch_req)
    port.propose_patch(replace(patch_req, feedback="tests failed: AKIAABCDEFGHIJKLMNOP"))
    last_user = [m for m in fake.seen[-1] if m["role"] == "user"][-1]["content"]
    assert last_user.startswith("Aegis checks rejected") and "AKIA" not in last_user
    s = port.summary(patch_req.work_item)
    assert s["retries"] == 1 and list(s["retry_reasons"].values()) == [1]
    assert all("AKIA" not in k for k in s["retry_reasons"])


def test_budget_hold_when_model_never_submits(tree, patch_req):
    port = AgentLoopPort(FakeAdapter([turn(text="thinking")] * 9), LoopBudgets(max_turns=3))
    port.bind_tree(str(tree))
    with pytest.raises(PortError) as e:
        port.propose_patch(patch_req)
    assert e.value.kind == "budget" and "3 turns" in e.value.detail


def test_invalid_submit_and_unknown_tool_are_tool_errors(tree, patch_req):
    fake = FakeAdapter([turn(call("submit_patch", **{**VALID_PATCH, "work_item": "other"})),
                        turn(call("rm_rf")),
                        turn(call("submit_patch", **VALID_PATCH))])
    port = AgentLoopPort(fake)
    port.bind_tree(str(tree))
    inf = port.propose_patch(patch_req)
    assert inf.value["work_item"] == "wi-1" and len(inf.leaves) == 3
    tool_msgs = [m["content"] for m in fake.seen[-1] if m["role"] == "tool"]
    assert "work_item" in tool_msgs[0] and "rm_rf" in tool_msgs[1]


def test_submit_for_other_phase_is_unknown(tree, patch_req):
    fake = FakeAdapter([turn(call("submit_tests")), turn(call("submit_patch", **VALID_PATCH))])
    port = AgentLoopPort(fake)
    port.bind_tree(str(tree))
    port.propose_patch(patch_req)
    assert "unknown tool: submit_tests" in [m for m in fake.seen[-1] if m["role"] == "tool"][0]["content"]


def test_too_many_tool_calls_in_one_turn(tree, patch_req):
    reads = [call("list_files") for _ in range(3)]
    fake = FakeAdapter([turn(*reads), turn(call("submit_patch", **VALID_PATCH))])
    port = AgentLoopPort(fake, LoopBudgets(max_tool_calls=2))
    port.bind_tree(str(tree))
    port.propose_patch(patch_req)
    tool_msgs = [m["content"] for m in fake.seen[-1] if m["role"] == "tool"]
    assert len(tool_msgs) == 3 and tool_msgs[2].startswith("too many tool calls in one turn (max 2)\n\n[Aegis: ")
    assert "too many" not in tool_msgs[1]


def test_decline_is_refusal(tree, patch_req):
    port = AgentLoopPort(FakeAdapter([turn(call("decline", reason="cannot do this safely"))]))
    port.bind_tree(str(tree))
    with pytest.raises(PortError) as e:
        port.propose_patch(patch_req)
    assert e.value.kind == "refusal" and e.value.detail.startswith("declined:")


def test_json_mode_parses_actions(tree, patch_req):
    fake = FakeAdapter([turn(text="not json"),
                        turn(text=json.dumps({"tool": "list_files", "arguments": {}})),
                        turn(text=json.dumps({"tool": "submit_patch", "arguments": VALID_PATCH}))])
    fake.supports_tools = False
    port = AgentLoopPort(fake, tool_mode="json")
    port.bind_tree(str(tree))
    inf = port.propose_patch(patch_req)
    assert inf.value["work_item"] == "wi-1" and fake.tools_seen == [None, None, None]
    users = [m["content"] for m in fake.seen[-1] if m["role"] == "user"]
    assert any(u.startswith("Call one of the tools, or a submit tool.") for u in users)
    assert any(u.startswith("Result of list_files:") for u in users)


def test_token_ceiling(tree, patch_req):
    port = AgentLoopPort(FakeAdapter([turn(text="x", usage={"input_tokens": 600})] * 5),
                         LoopBudgets(token_ceiling=1000))
    port.bind_tree(str(tree))
    with pytest.raises(PortError) as e:
        port.propose_patch(patch_req)
    assert e.value.kind == "budget" and "token ceiling 1000" in e.value.detail
    assert port.summary("wi-1")["turns"] == 2


def test_native_mode_requires_tool_support(tree, patch_req):
    fake = FakeAdapter([])
    fake.supports_tools = False
    port = AgentLoopPort(fake)
    port.bind_tree(str(tree))
    with pytest.raises(PortError) as e:
        port.propose_patch(patch_req)
    assert e.value.kind == "unsupported" and fake.seen == []


def test_propose_before_bind_tree_fails(patch_req):
    with pytest.raises(PortError) as e:
        AgentLoopPort(FakeAdapter([])).propose_patch(patch_req)
    assert e.value.kind == "invalid_output" and "bind_tree" in e.value.detail


def test_model_stop_kinds(tree, patch_req):
    for stop, kind in (("refusal", "refusal"), ("max_tokens", "max_tokens"), ("other", "invalid_output")):
        port = AgentLoopPort(FakeAdapter([turn(stop=stop)]))
        port.bind_tree(str(tree))
        with pytest.raises(PortError) as e:
            port.propose_patch(patch_req)
        assert e.value.kind == kind


# ------------------------------------------------------------ final-review fixes

def test_decline_reason_is_scrubbed_stripped_and_capped(tree, patch_req):
    """I3: the decline reason reaches PortError -> verdict -> run record; no secrets, no control characters."""
    reason = "AKIAABCDEFGHIJKLMNOP \x1b[31mred\x07 ‮evil\nline2 \ud800" + "x" * 500
    port = AgentLoopPort(FakeAdapter([turn(call("decline", reason=reason))]))
    port.bind_tree(str(tree))
    with pytest.raises(PortError) as e:
        port.propose_patch(patch_req)
    d = e.value.detail
    assert e.value.kind == "refusal" and d.startswith("declined: ")
    assert "AKIA" not in d and "<REDACTED:" in d
    assert not any(ord(ch) < 32 or 0x7f <= ord(ch) < 0xa0 or ch in "‮\ud800" for ch in d), repr(d)
    assert len(d) <= len("declined: ") + 200
    d.encode("utf-8")


def test_unknown_tool_name_is_a_placeholder_in_leaves(tree, patch_req):
    """I3: a model-chosen unknown tool name never lands in the signed leaf; the error text caps and scrubs it."""
    long_name = "AKIAABCDEFGHIJKLMNOP-" + "z" * 5000
    fake = FakeAdapter([turn(call("rm_rf"), ToolCall("c-long", long_name, {})),
                        turn(call("submit_patch", **VALID_PATCH))])
    port = AgentLoopPort(fake)
    port.bind_tree(str(tree))
    inf = port.propose_patch(patch_req)
    calls = inf.leaves[0]["tool_calls"]
    assert [c["name"] for c in calls] == ["<unknown>", "<unknown>"]
    assert all(len(c["name_sha3"]) == 64 for c in calls) and calls[0]["name_sha3"] != calls[1]["name_sha3"]
    assert inf.leaves[1]["tool_calls"][0]["name"] == "submit_patch" and "name_sha3" not in inf.leaves[1]["tool_calls"][0]
    tool_msgs = [m["content"] for m in fake.seen[-1] if m["role"] == "tool"]
    assert "rm_rf" in tool_msgs[0]
    assert "AKIA" not in tool_msgs[1] and len(tool_msgs[1]) < 200


def test_lone_surrogates_are_tool_errors_not_crashes(tree, patch_req):
    """I4: a lone surrogate in arguments or a tool name keeps the loop going (tool error), never aborts the run."""
    fake = FakeAdapter([turn(call("read_file_range", path="\ud800"), ToolCall("c-x", "nope\ud800", {"a": "\udcff"})),
                        turn(call("submit_patch", **VALID_PATCH), text="\ud800")])
    port = AgentLoopPort(fake)
    port.bind_tree(str(tree))
    inf = port.propose_patch(patch_req)
    assert inf.value["diff"] == VALID_PATCH["diff"] and len(inf.leaves) == 2
    tool_msgs = [m["content"] for m in fake.seen[-1] if m["role"] == "tool"]
    assert tool_msgs[0].startswith("read_file_range:") and "unknown tool" in tool_msgs[1]


def test_unexpected_exception_after_converse_is_invalid_output_with_leaves(tree, patch_req):
    """I4(b): anything but a PortError while processing a turn becomes PortError(invalid_output) - a HOLD."""
    fake = FakeAdapter([turn(call("list_files")), turn(ToolCall("c-bad", "list_files", {"x": object()}))])
    port = AgentLoopPort(fake)
    port.bind_tree(str(tree))
    with pytest.raises(PortError) as e:
        port.propose_patch(patch_req)
    assert e.value.kind == "invalid_output" and "object" not in e.value.detail
    assert [l["turn"] for l in e.value.leaves] == [1]


def test_port_error_carries_turn_leaves(tree, patch_req):
    """I5: every HOLD out of the loop carries the leaves of the turns it made (budget, decline)."""
    port = AgentLoopPort(FakeAdapter([turn(call("list_files"))] * 3), LoopBudgets(max_turns=2))
    port.bind_tree(str(tree))
    with pytest.raises(PortError) as e:
        port.propose_patch(patch_req)
    assert e.value.kind == "budget" and [l["turn"] for l in e.value.leaves] == [1, 2]
    port = AgentLoopPort(FakeAdapter([turn(call("list_files")), turn(call("decline", reason="no"))]))
    port.bind_tree(str(tree))
    with pytest.raises(PortError) as e:
        port.propose_patch(patch_req)
    assert [l["turn"] for l in e.value.leaves] == [1, 2] and e.value.leaves[1]["tool_calls"][0]["name"] == "decline"


def test_bind_tree_passes_denied_paths(tree, patch_req):
    (tree / "link.txt").write_text("outside\n")
    fake = FakeAdapter([turn(call("read_file_range", path="link.txt")), turn(call("submit_patch", **VALID_PATCH))])
    port = AgentLoopPort(fake)
    port.bind_tree(str(tree), (), denied=frozenset({"link.txt"}))
    port.propose_patch(patch_req)
    tool_msgs = [m["content"] for m in fake.seen[-1] if m["role"] == "tool"]
    assert tool_msgs[0].startswith("path refused") and "outside" not in tool_msgs[0]


def test_feedback_and_tool_output_use_extended_scrub(tree, patch_req):
    (tree / "settings.ini").write_text("password = hunter2hunter2\n")
    fake = FakeAdapter([turn(call("submit_patch", **VALID_PATCH)),
                        turn(call("read_file_range", path="settings.ini")), turn(call("submit_patch", **VALID_PATCH))])
    port = AgentLoopPort(fake)
    port.bind_tree(str(tree))
    port.propose_patch(patch_req)
    port.propose_patch(replace(patch_req, feedback="DB_PASSWORD=s3cretpw99\n"))
    sent = json.dumps(fake.seen[-1])
    assert "hunter2" not in sent and "s3cretpw99" not in sent


def test_first_message_uses_extended_scrub_single_shot_does_not(tree, patch_req):
    """The loop's first user message (work-item files) gets the wider scrub; single-shot rendering is unchanged."""
    from aegis.inference.port import render_user
    req = replace(patch_req, files=(CodeFile("auth/settings.ini", "password = hunter2hunter2\n"),))
    fake = FakeAdapter([turn(call("submit_patch", **VALID_PATCH))])
    port = AgentLoopPort(fake)
    port.bind_tree(str(tree))
    inf = port.propose_patch(req)
    assert "hunter2" not in fake.seen[0][0]["content"] and inf.leaves[0]["redactions"] == 1
    assert "hunter2hunter2" in render_user("propose_patch", req)[0]


@pytest.mark.parametrize("mode", ["native", "json"])
def test_the_model_is_told_its_turn_limit_and_what_is_left(tree, patch_req, mode):
    def say(name, **args):
        return turn(call(name, **args)) if mode == "native" else turn(text=json.dumps({"tool": name, "arguments": args}))

    class Seen(FakeAdapter):
        def converse(self, system, messages, tools, effort):
            self.system = system
            return super().converse(system, messages, tools, effort)

    fake = Seen([say("list_files"), say("list_files"), say("list_files"), say("submit_patch", **VALID_PATCH),
                 say("submit_patch", **VALID_PATCH)])
    port = AgentLoopPort(fake, LoopBudgets(max_turns=5), tool_mode=mode)
    port.bind_tree(str(tree))
    port.propose_patch(patch_req)
    port.propose_patch(replace(patch_req, feedback="tests failed"))
    assert "at most 5 turns" in fake.system
    last = [m[-1]["content"] for m in fake.seen]
    assert "turns left" not in last[0]
    assert last[1].endswith("[Aegis: 4 of 5 turns left.]") and last[2].endswith("[Aegis: 3 of 5 turns left.]")
    assert last[3].endswith("[Aegis: 2 of 5 turns left. Submit now, or decline.]")
    assert "tests failed" in last[4] and last[4].endswith("[Aegis: last turn. Submit now, or decline.]")
    for a, b in zip(fake.seen, fake.seen[1:]):
        assert b[:len(a)] == a  # history only grows


def test_a_reply_without_a_tool_call_also_hears_what_is_left(tree, patch_req):
    fake = FakeAdapter([turn(text="thinking"), turn(call("submit_patch", **VALID_PATCH))])
    port = AgentLoopPort(fake, LoopBudgets(max_turns=6))
    port.bind_tree(str(tree))
    port.propose_patch(patch_req)
    assert fake.seen[1][-1]["content"].endswith("[Aegis: 5 of 6 turns left.]")


def test_the_default_turn_limit_matches_the_command_line():
    import argparse
    from aegis import cli
    ap = argparse.ArgumentParser()
    cli._provider_args(ap)
    assert ap.parse_args([]).max_turns == LoopBudgets().max_turns == 24
