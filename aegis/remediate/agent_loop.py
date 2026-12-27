"""Provider-neutral agent loop: the user's model explores the repo through read-only tools, then submits a
proposal that Aegis's deterministic gates check as usual. The loop adds no way to write to the tree.

One conversation per (work_item, phase). A repeat call with feedback continues it. Every budget breach, decline
or unsupported adapter raises PortError (a HOLD), never a partial result. The PortError carries the leaves of the
turns made so far (`e.leaves`), so the orchestrator can record them. Any other exception while handling a turn is
mapped to PortError("invalid_output"): model output can never abort a run."""
from __future__ import annotations

import dataclasses
import json
import time
import unicodedata
from dataclasses import dataclass, field

from ..inference.port import (EFFORT, Inferred, InferenceMeta, ModelDescriptor, PortError, ToolCall, ToolSpec,
                              _sha3, render_user, safe_host, system_prompt)
from ..inference.schemas import SCHEMAS, validate
from ..inference.scrub import scrub
from .explore import TOOLS, Explorer

LEAF_SCHEMA_ID = "aegis.agent_turn.v1"
_NUDGE = "Call one of the tools, or a submit tool."
_PHASES = {"propose_patch": ("patch", "submit_patch"), "propose_tests": ("tests", "submit_tests"),
           "describe_change": ("describe", "submit_description")}
_DECLINE = ToolSpec("decline", "Give up on this work item; Aegis will hold it for a human.",
                    {"type": "object", "additionalProperties": False, "required": ["reason"],
                     "properties": {"reason": {"type": "string"}}})


@dataclass(frozen=True)
class LoopBudgets:
    max_turns: int = 24
    max_tool_calls: int = 8
    max_tool_result_bytes: int = 65536
    token_ceiling: int | None = None


@dataclass
class _Conv:
    system: str
    messages: list
    turns: int = 0


@dataclass
class _Stats:
    turns: int = 0
    tool_calls: int = 0
    submits: int = 0
    retries: int = 0
    retry_reasons: dict = field(default_factory=dict)
    input_tokens: int = 0
    output_tokens: int = 0


def _submit_spec(op: str) -> ToolSpec:
    name = _PHASES[op][1]
    return ToolSpec(name, f"Submit your final {op} result. Aegis validates it and runs its checks.", SCHEMAS[op][1])


def _hash_json(obj) -> str:
    """sha3 of canonical JSON (as attest.canonical_json), surrogate-safe: hashing model output never raises on a
    lone surrogate. Identical to canonical_json for every valid string."""
    return _sha3(json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                 .encode("utf-8", "surrogatepass"))


def _clean(text, limit: int) -> str:
    """Model text bound for records or error messages: control/format characters (terminal escapes, bidi
    overrides) and lone surrogates dropped, newlines and tabs as spaces, scrubbed, then capped."""
    text = "".join(" " if ch in "\n\r\t" else ch for ch in str(text))
    text = "".join(ch for ch in text if unicodedata.category(ch)[0] != "C")
    return scrub(text, extended=True)[0][:limit]


def _ints(usage: dict) -> dict:
    return {k: v for k, v in (usage or {}).items() if isinstance(v, int) and not isinstance(v, bool)}


class AgentLoopPort:
    retries_late_checks = True

    def __init__(self, adapter, budgets: LoopBudgets = LoopBudgets(), tool_mode: str = "native"):
        assert tool_mode in ("native", "json"), tool_mode
        self.adapter, self.budgets, self.tool_mode = adapter, budgets, tool_mode
        self._explorer: Explorer | None = None
        self._convs: dict[tuple[str, str], _Conv] = {}
        self._stats: dict[str, _Stats] = {}
        self._switched: set[str] = set()  # work items whose own run switched native -> json (later items start in json)

    def describe(self) -> ModelDescriptor:
        d = self.adapter.describe()
        return dataclasses.replace(d, adapter_version=d.adapter_version + "+agent-loop-1")

    def bind_tree(self, tree: str, allowed_dependencies: tuple[str, ...] = (),
                  denied: frozenset[str] = frozenset()) -> None:
        """denied: tree-relative paths the explorer refuses and hides (the orchestrator passes the repo's symlinks)."""
        self._explorer = Explorer(tree, allowed_dependencies, max_bytes=self.budgets.max_tool_result_bytes,
                                  denied=denied)

    def propose_patch(self, req) -> Inferred[dict]:
        return self._run("propose_patch", req)

    def propose_tests(self, req) -> Inferred[dict]:
        return self._run("propose_tests", req)

    def describe_change(self, req) -> Inferred[dict]:
        return self._run("describe_change", req)

    def summary(self, work_item: str) -> dict:
        s = self._stats.get(work_item, _Stats())
        out = {"turns": s.turns, "tool_calls": s.tool_calls, "submits": s.submits, "retries": s.retries,
               "retry_reasons": dict(s.retry_reasons), "input_tokens": s.input_tokens,
               "output_tokens": s.output_tokens}
        if work_item in self._switched:
            out["tool_mode"] = {"started": "native", "ended": "json"}
        return out

    def fall_back_to_json(self, work_item: str) -> bool:
        """Switch from native tool calls to JSON tool mode after the model broke the tool protocol (the HOLD action
        table's CHANGE row for invalid_output). Once per port: True when it switched, False when already in JSON mode
        or replaying a recorded transcript (whose turns cannot change). The work item's open conversations start
        over, so no conversation mixes the two formats; later work items start in JSON mode, and only this one's
        summary reports the switch."""
        if self.tool_mode == "json" or self.adapter.describe().provider == "recorded":
            return False
        self.tool_mode = "json"
        self._switched.add(work_item)
        for key in [k for k in self._convs if k[0] == work_item]:
            del self._convs[key]
        return True

    # ------------------------------------------------------------ internals

    def _addendum(self, op: str, tools: list[ToolSpec]) -> str:
        submit = _PHASES[op][1]
        text = (f"\n\nYou may explore the repository with read-only tools, then finish by calling exactly one "
                f"submit tool ({submit}) or `decline`. Aegis re-checks every submission.\n"
                f"You have at most {self.budgets.max_turns} turns, one reply each. Reading and resubmitting after a "
                f"rejection both use them, and running out holds the work item, so submit while turns are left.")
        if self.tool_mode == "json":
            listing = "\n".join(f"- {t.name}: {t.description} parameters: {json.dumps(t.parameters, sort_keys=True)}"
                                for t in tools)
            text += ("\nTools are called by replying with exactly one JSON object and nothing else: "
                     '{"tool": "<name>", "arguments": {...}}. Available tools:\n' + listing)
        return text

    def _say_turns_left(self, conv: _Conv) -> None:
        """Add what is left to the newest message, before it is sent: earlier messages never change. A replayed transcript
        is checked without this note (recorded_agent.TURNS_NOTE)."""
        left = self.budgets.max_turns - conv.turns
        if left > 0:
            note = "last turn." if left == 1 else f"{left} of {self.budgets.max_turns} turns left."
            conv.messages[-1]["content"] += f"\n\n[Aegis: {note}{' Submit now, or decline.' if left <= 2 else ''}]"

    def _run(self, op: str, req) -> Inferred[dict]:
        phase, submit_name = _PHASES[op]
        if self._explorer is None:
            raise PortError("invalid_output", "agent loop: bind_tree not called")
        native = self.tool_mode == "native"
        if native and not getattr(self.adapter, "supports_tools", False):
            raise PortError("unsupported", f"{type(self.adapter).__name__} has no tool calling; use --tool-mode json")
        wi = req.work_item
        tools = list(TOOLS) + [_submit_spec(op), _DECLINE]
        stats = self._stats.setdefault(wi, _Stats())
        key = (wi, phase)
        pending_redactions, feedback_sha3 = 0, None
        conv = self._convs.get(key)
        if conv is None:
            user, pending_redactions = render_user(op, req, extended=True)
            conv = self._convs[key] = _Conv(system_prompt(op, req) + self._addendum(op, tools),
                                            [{"role": "user", "content": user}])
        elif (req.feedback or "").strip():
            fb, n = scrub(req.feedback, extended=True)
            pending_redactions += n
            feedback_sha3 = _sha3(fb.encode())
            conv.messages.append({"role": "user", "content": "Aegis checks rejected your last submission:\n" + fb})
            self._say_turns_left(conv)
            stats.retries += 1
            reason = fb.strip().split("\n", 1)[0][:80]
            stats.retry_reasons[reason] = stats.retry_reasons.get(reason, 0) + 1
        d = self.describe()
        known = {t.name for t in TOOLS}
        recordable = known | {submit_name, _DECLINE.name}  # names that may appear verbatim in a leaf
        leaves: list[dict] = []
        usage_sum: dict = {}
        redactions_total = 0
        latency = 0
        last = None

        try:
            while True:
                b = self.budgets
                if conv.turns >= b.max_turns:
                    raise PortError("budget", f"{phase}: {b.max_turns} turns used")
                if b.token_ceiling is not None and stats.input_tokens + stats.output_tokens >= b.token_ceiling:
                    raise PortError("budget", f"token ceiling {b.token_ceiling} reached in {phase}")
                conv.turns += 1
                stats.turns += 1
                turn_no = conv.turns
                snapshot = [dict(m) for m in conv.messages]
                prompt_sha3 = _hash_json({"model": d.model_requested, "system": conv.system,
                                          "messages": snapshot, "tools": [t.name for t in tools]})
                t0 = time.monotonic()
                try:
                    turn = self.adapter.converse(conv.system, snapshot, tools if native else None, EFFORT[op])
                except PortError:
                    raise
                except Exception as e:
                    raise PortError("provider_error", type(e).__name__) from e
                latency += int((time.monotonic() - t0) * 1000)
                usage = _ints(turn.usage)
                stats.input_tokens += usage.get("input_tokens", 0)
                stats.output_tokens += usage.get("output_tokens", 0)
                for k, v in usage.items():
                    usage_sum[k] = usage_sum.get(k, 0) + v
                if turn.stop == "refusal":
                    raise PortError("refusal", _clean(turn.detail or "", 200) or "model declined")
                if turn.stop == "max_tokens":
                    raise PortError("max_tokens", "output truncated mid-turn")
                if turn.stop not in ("tool_use", "complete"):
                    raise PortError("invalid_output", _clean(turn.detail or f"unexpected stop {turn.stop}", 200))

                calls = turn.tool_calls
                if not native:
                    calls = self._parse_json_call(turn.text, turn_no)
                response_sha3 = _hash_json({"text": turn.text,
                                            "tool_calls": [[c.name, c.arguments] for c in turn.tool_calls]})
                conv.messages.append({"role": "assistant", "content": turn.text,
                                      "tool_calls": [{"id": c.id, "name": c.name, "arguments": c.arguments}
                                                     for c in calls] if native else []})
                leaf_calls: list[dict] = []
                turn_redactions = pending_redactions
                pending_redactions = 0
                result_value = None
                declined = None

                if not calls:
                    conv.messages.append({"role": "user", "content": _NUDGE})
                for i, c in enumerate(calls):
                    stats.tool_calls += 1
                    truncated = False
                    if result_value is not None:
                        out = "skipped: a submission was already accepted this turn"
                    elif i >= b.max_tool_calls:
                        out = f"too many tool calls in one turn (max {b.max_tool_calls})"
                    elif c.name in known:
                        r = self._explorer.run(c.name, c.arguments)
                        out, truncated = r.content, r.truncated
                        turn_redactions += r.redactions
                    elif c.name == "decline":
                        reason = c.arguments.get("reason", "") if isinstance(c.arguments, dict) else ""
                        declined = "declined: " + _clean(reason, 200)
                        out = "declined"
                    elif c.name == submit_name:
                        errs = validate(op, c.arguments) if isinstance(c.arguments, dict) else ["<root>: not an object"]
                        # The PR description schema has no work_item field (additionalProperties: false).
                        if not errs and "work_item" in SCHEMAS[op][1]["properties"] and c.arguments.get("work_item") != wi:
                            errs = [f"work_item: must be {wi}"]
                        if errs:
                            out = "submission invalid: " + "; ".join(errs)[:1500]
                        else:
                            stats.submits += 1
                            result_value = c.arguments
                            out = "submission accepted; Aegis is now checking it"
                    else:
                        out = f"unknown tool: {_clean(c.name, 64)}"
                    out, n = scrub(out, extended=True)
                    turn_redactions += n
                    call_leaf = {"name": c.name if c.name in recordable else "<unknown>",
                                 "arguments_sha3": _hash_json(c.arguments),
                                 "result_sha3": _sha3(out.encode("utf-8", "surrogatepass")), "truncated": truncated}
                    if c.name not in recordable:  # the model's name is bound by hash, never recorded verbatim
                        call_leaf["name_sha3"] = _sha3(str(c.name).encode("utf-8", "surrogatepass"))
                    leaf_calls.append(call_leaf)
                    if native:
                        conv.messages.append({"role": "tool", "tool_call_id": c.id, "name": c.name, "content": out})
                    else:
                        conv.messages.append({"role": "user", "content": f"Result of {c.name}:\n{out}"})
                    if declined:
                        break

                leaf = {"work_item": wi, "op": "agent_turn", "phase": phase, "turn": turn_no, "provider": d.provider,
                        "model_requested": d.model_requested, "model_answered": turn.model_answered or d.model_requested,
                        "schema_id": LEAF_SCHEMA_ID, "prompt_sha3": prompt_sha3, "response_sha3": response_sha3,
                        "redactions": turn_redactions, "tool_calls": leaf_calls, "feedback_sha3": feedback_sha3}
                feedback_sha3 = None
                host = safe_host(getattr(self.adapter, "endpoint_host", lambda: None)())
                if host:
                    leaf["endpoint_host"] = host
                leaves.append(leaf)
                redactions_total += turn_redactions
                last = (leaf, prompt_sha3, response_sha3, turn.model_answered or d.model_requested)

                if declined:
                    raise PortError("refusal", declined)
                if result_value is not None:
                    schema_id = SCHEMAS[op][0]
                    meta = InferenceMeta(op=op, provider=d.provider, model_requested=d.model_requested,
                                         model_answered=last[3], schema_id=schema_id, prompt_sha3=last[1],
                                         response_sha3=last[2], usage=usage_sum, latency_ms=latency,
                                         redactions=redactions_total, endpoint_host=host)
                    return Inferred(value=result_value, meta=meta, leaves=tuple(leaves))
                self._say_turns_left(conv)
        except PortError as e:
            if getattr(e, "leaves", None) is None:
                e.leaves = tuple(leaves)
            raise
        except Exception as e:
            err = PortError("invalid_output", f"agent loop: could not handle the model's turn ({type(e).__name__})")
            err.leaves = tuple(leaves)
            raise err from e

    def _parse_json_call(self, text: str, turn_no: int) -> tuple[ToolCall, ...]:
        try:
            obj = json.loads(text.strip())
        except ValueError:
            return ()
        if (not isinstance(obj, dict) or not isinstance(obj.get("tool"), str)
                or not isinstance(obj.get("arguments"), dict)):
            return ()
        return (ToolCall(f"json-{turn_no}", obj["tool"], obj["arguments"]),)
