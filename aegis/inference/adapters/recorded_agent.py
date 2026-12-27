"""Recorded agent adapter: replays a scripted multi-turn agent session. Before each turn it checks that the
tool results the loop produced for the previous turn hash to what was recorded; any mismatch (or running out of
script) fails closed with PortError("replay_divergence"). Used by tests and audits, never in production."""
from __future__ import annotations

import json
import re

from ..port import AgentTurn, BasePort, ModelDescriptor, PortError, ToolCall, _sha3

_RESULT_PREFIX = "Result of "
# What the loop adds to its newest message (AgentLoopPort._say_turns_left). It is not part of a tool's result, so a
# transcript replays under any turn limit, and those recorded before the note existed still replay.
TURNS_NOTE = re.compile(r"\n\n\[Aegis: (?:last turn|\d+ of \d+ turns left)\.(?: Submit now, or decline\.)?\]\Z")


def _tool_results(messages: list) -> list[tuple[str | None, str]]:
    """(name, content) of tool results appended after the last assistant message, in order.
    Native: role "tool" messages. Json mode: user messages "Result of <name>:\\n<content>"."""
    last = max((i for i, m in enumerate(messages) if m.get("role") == "assistant"), default=None)
    if last is None:
        return []
    out: list[tuple[str | None, str]] = []
    for m in messages[last + 1:]:
        content = m.get("content")
        if not isinstance(content, str):
            continue
        content = TURNS_NOTE.sub("", content)
        if m.get("role") == "tool":
            out.append((m.get("name"), content))
        elif m.get("role") == "user" and content.startswith(_RESULT_PREFIX) and ":\n" in content:
            name, _, body = content[len(_RESULT_PREFIX):].partition(":\n")
            out.append((name, body))
    return out


def _validate(turns, model) -> None:
    if not isinstance(model, str) or not model:
        raise ValueError("recorded agent: model must be a non-empty string")
    if not isinstance(turns, list):
        raise ValueError("recorded agent: turns must be a list")
    for i, t in enumerate(turns):
        if not isinstance(t, dict):
            raise ValueError(f"recorded agent: turn {i} must be an object")
        if "text" in t and not isinstance(t["text"], str):
            raise ValueError(f"recorded agent: turn {i} text must be a string")
        if "stop" in t and not isinstance(t["stop"], str):
            raise ValueError(f"recorded agent: turn {i} stop must be a string")
        usage = t.get("usage", {})
        if not isinstance(usage, dict) or not all(isinstance(v, int) and not isinstance(v, bool)
                                                  for v in usage.values()):
            raise ValueError(f"recorded agent: turn {i} usage must map to ints")
        calls = t.get("tool_calls", [])
        if not isinstance(calls, list):
            raise ValueError(f"recorded agent: turn {i} tool_calls must be a list")
        for j, c in enumerate(calls):
            if (not isinstance(c, dict) or not isinstance(c.get("name"), str)
                    or not isinstance(c.get("arguments"), dict)
                    or not isinstance(c.get("expect_result_sha3", ""), str)):
                raise ValueError(f"recorded agent: turn {i} call {j} needs name, arguments"
                                 " and optional string expect_result_sha3")


class RecordedAgentAdapter(BasePort):
    supports_tools = True

    def __init__(self, turns: list[dict], model: str = "recorded-agent-model"):
        _validate(turns, model)
        self.turns = [dict(t) for t in turns]
        self.model = model
        self._next = 0

    @classmethod
    def from_file(cls, path: str) -> "RecordedAgentAdapter":
        try:
            with open(path, encoding="utf-8") as f:
                doc = json.load(f)
        except (OSError, ValueError) as e:
            raise ValueError(f"recorded agent: cannot read {path}: {type(e).__name__}") from e
        if not isinstance(doc, dict) or "model" not in doc or "turns" not in doc:
            raise ValueError('recorded agent: file must be {"model": str, "turns": [...]}')
        return cls(doc["turns"], doc["model"])

    def describe(self) -> ModelDescriptor:
        return ModelDescriptor(provider="recorded", model_requested=self.model,
                               adapter_version=f"recorded-agent-{self.ADAPTER_VERSION}")

    def _check_previous(self, messages: list) -> None:
        if self._next == 0:
            return
        prev = self._next - 1
        results = _tool_results(messages)
        if not results and not any(m.get("role") == "assistant" for m in messages):
            return  # a fresh conversation, nothing of ours to check
        for j, c in enumerate(self.turns[prev].get("tool_calls", [])):
            expect = c.get("expect_result_sha3")
            if expect is None:
                continue
            got = results[j] if j < len(results) else None
            if got is None or got[0] != c["name"] or _sha3(got[1].encode()) != expect:
                raise PortError("replay_divergence", f"{c['name']} result differs at turn {prev}")

    def converse(self, system, messages, tools, effort) -> AgentTurn:
        if self._next >= len(self.turns):
            raise PortError("replay_divergence", "transcript exhausted")
        self._check_previous(messages)
        k = self._next
        t = self.turns[k]
        self._next += 1
        calls = tuple(ToolCall(f"rec-{k}-{i}", c["name"], c["arguments"])
                      for i, c in enumerate(t.get("tool_calls", [])))
        return AgentTurn(text=t.get("text", ""), tool_calls=calls,
                         stop=t.get("stop") or ("tool_use" if calls else "complete"),
                         usage=dict(t.get("usage", {})), model_answered=self.model)


class TranscriptRecorder:
    """Wraps a live agent adapter and records each turn in the replay format above, so a live run can be replayed
    with `--agent-transcript`. Before each turn it fills in the previous turn's expect_result_sha3 values from the
    tool results the loop appended (the same check replay makes). Everything else is delegated unchanged."""

    def __init__(self, adapter):
        self._inner = adapter
        self.turns: list[dict] = []

    def __getattr__(self, name):
        return getattr(self._inner, name)

    def _hash_previous(self, messages: list) -> None:
        if not self.turns:
            return
        results = _tool_results(messages)
        if not results and not any(m.get("role") == "assistant" for m in messages):
            return  # a fresh conversation: the previous turn's results were never sent back
        for j, c in enumerate(self.turns[-1].get("tool_calls", [])):
            if j < len(results) and results[j][0] == c["name"]:
                c["expect_result_sha3"] = _sha3(results[j][1].encode())

    def converse(self, system, messages, tools, effort) -> AgentTurn:
        self._hash_previous(messages)
        turn = self._inner.converse(system, messages, tools, effort)
        self.turns.append({"text": turn.text, "stop": turn.stop,
                           "usage": {k: v for k, v in (turn.usage or {}).items()
                                     if isinstance(v, int) and not isinstance(v, bool)},
                           "tool_calls": [{"name": c.name, "arguments": dict(c.arguments)}
                                          for c in turn.tool_calls]})
        return turn

    def document(self) -> dict:
        model = getattr(self._inner.describe(), "model_requested", "") or "recorded-agent-model"
        return {"model": model, "turns": self.turns}
