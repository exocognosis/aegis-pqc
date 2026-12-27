"""Anthropic adapter: Claude on the Claude API, Amazon Bedrock, Google Vertex AI
or Microsoft Foundry, through the official `anthropic` SDK.

The client's own credentials and account are used (platform clients read their
standard environment / cloud credentials). Aegis ships none.

- Structured outputs via `output_config.format` (JSON Schema); the response is
  validated again client-side by BasePort.
- Effort set explicitly per operation (Claude Opus 5.5 defaults to `medium`).
- `stop_reason` is checked before content: `refusal` and `max_tokens` become
  PortErrors, which the orchestrator turns into HOLD.
- On the Claude API, server-side refusal fallbacks are on by default
  (`fallbacks: "default"`); the model that actually answered is recorded.
  Pass fallbacks=False to disable. Bedrock/Vertex/Foundry do not offer
  server-side fallbacks, so a refusal there is a HOLD.
- `base_url` points the Claude API client at a gateway or proxy in front of it
  (the normal Anthropic credentials are used).
- platform "anthropic-compat" talks to any other endpoint, hosted or local, that
  speaks the Anthropic Messages protocol. Its key comes only from its own
  environment variable (AEGIS_ANTHROPIC_COMPAT_API_KEY by default), never from
  ANTHROPIC_API_KEY or a stored login, so a third-party endpoint never receives
  Anthropic credentials. Claude-only request fields (effort, server-side
  fallbacks) are not sent there.
"""
from __future__ import annotations

import os

from ..port import AgentTurn, BasePort, ModelDescriptor, RawCompletion, ToolCall, ToolSpec
from .openai_compat import _endpoint_ok

DEFAULT_MODEL = "claude-opus-5-5"
FALLBACK_BETA = "server-side-fallback-2026-07-01"
MAX_TOKENS = 64000  # includes the model's thinking, which 16000 left too little room beside a large patch
COMPAT_MAX_TOKENS = 16000  # many compatible servers cap output lower, and not all of them stream
PLATFORMS = ("anthropic", "bedrock", "vertex", "foundry")
COMPAT = "anthropic-compat"
COMPAT_KEY_ENV = "AEGIS_ANTHROPIC_COMPAT_API_KEY"
NO_KEY = "aegis-no-key"  # sent to a keyless compat endpoint (most local servers) so the SDK has a credential to use


def make_client(platform: str, **kw):
    import anthropic
    if platform == "anthropic":
        return anthropic.Anthropic(**kw)
    if platform == "bedrock":
        return anthropic.AnthropicBedrockMantle(**kw)      # aws_region=...
    if platform == "vertex":
        return anthropic.AnthropicVertex(**kw)             # project_id=..., region=...
    if platform == "foundry":
        return anthropic.AnthropicFoundry(**kw)            # api_key=..., resource=...
    raise ValueError(f"unknown platform {platform!r}; expected one of {PLATFORMS}")


class AnthropicPort(BasePort):
    supports_tools = True

    def __init__(self, platform: str = "anthropic", model: str | None = None, client=None,
                 fallbacks: bool = True, max_tokens: int | None = None, base_url: str | None = None,
                 api_key_env: str = COMPAT_KEY_ENV, **client_kw):
        if platform not in PLATFORMS + (COMPAT,):
            raise ValueError(f"unknown platform {platform!r}")
        self.compat = platform == COMPAT
        if base_url is not None:
            if platform not in ("anthropic", COMPAT):
                raise ValueError(f"base_url applies to anthropic and {COMPAT} only, not {platform}")
            if not _endpoint_ok(base_url):
                raise ValueError("base_url must be https, or http on localhost")
        if self.compat and not (base_url and model):
            raise ValueError(f"{COMPAT} needs base_url and model")
        self.platform = platform
        default = ("anthropic." + DEFAULT_MODEL) if platform == "bedrock" else DEFAULT_MODEL
        self.model = model or default
        self.base_url = base_url.rstrip("/") if base_url else None
        if client is None:
            if self.compat:
                # An explicit api_key stops the SDK consulting ANTHROPIC_* variables and stored profiles.
                client = make_client("anthropic", base_url=self.base_url,
                                     api_key=os.environ.get(api_key_env) or NO_KEY, **client_kw)
            else:
                if self.base_url:
                    client_kw["base_url"] = self.base_url
                client = make_client(platform, **client_kw)
        self.client = client
        self.fallbacks = fallbacks and platform == "anthropic"
        self.max_tokens = max_tokens or (COMPAT_MAX_TOKENS if self.compat else MAX_TOKENS)

    def _output_config(self, effort, fmt=None) -> dict | None:
        cfg = {} if self.compat else {"effort": effort}
        if fmt is not None:
            cfg["format"] = fmt
        return cfg or None

    def _send(self, kwargs: dict):
        if self.compat:
            return self.client.messages.create(**kwargs)
        # The SDK refuses a large max_tokens unless the reply is streamed; it still returns one complete message.
        if self.fallbacks:
            stream = self.client.beta.messages.stream(betas=[FALLBACK_BETA], fallbacks="default", **kwargs)
        else:
            stream = self.client.messages.stream(**kwargs)
        with stream as s:
            return s.get_final_message()

    def endpoint_host(self):
        # The SDK client knows its endpoint (api.anthropic.com, the Bedrock/Vertex/Foundry regional host, or a proxy).
        return self.base_url or getattr(self.client, "base_url", None)

    def describe(self) -> ModelDescriptor:
        return ModelDescriptor(provider="anthropic-compatible" if self.compat else self.platform,
                               model_requested=self.model, adapter_version=f"anthropic-{self.ADAPTER_VERSION}")

    def _complete(self, op, system, user, schema_id, schema, effort) -> RawCompletion:
        kwargs = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "system": system,
            "messages": [{"role": "user", "content": user}],
            "output_config": self._output_config(effort, {"type": "json_schema", "schema": schema}),
        }
        resp = self._send(kwargs)

        usage = {}
        u = getattr(resp, "usage", None)
        if u is not None:
            usage = {k: getattr(u, k) for k in ("input_tokens", "output_tokens") if isinstance(getattr(u, k, None), int)}
        answered = getattr(resp, "model", "") or self.model

        if resp.stop_reason == "refusal":
            sd = getattr(resp, "stop_details", None)
            cat = getattr(sd, "category", None) if sd else None
            return RawCompletion(text="", model_answered=answered, stop="refusal", usage=usage,
                                 detail=f"declined (category={cat})")
        if resp.stop_reason == "max_tokens":
            return RawCompletion(text="", model_answered=answered, stop="max_tokens", usage=usage)
        text = next((b.text for b in resp.content if getattr(b, "type", "") == "text"), "")
        if resp.stop_reason != "end_turn":
            return RawCompletion(text=text, model_answered=answered, stop="other", usage=usage,
                                 detail=f"unexpected stop_reason {resp.stop_reason}")
        return RawCompletion(text=text, model_answered=answered, stop="complete", usage=usage)

    def converse(self, system: str, messages: list[dict], tools: list[ToolSpec] | None, effort: str) -> AgentTurn:
        kwargs = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "system": system,
            "messages": _to_anthropic_messages(messages),
        }
        cfg = self._output_config(effort)
        if cfg:
            kwargs["output_config"] = cfg
        if tools is not None:
            kwargs["tools"] = [{"name": t.name, "description": t.description, "input_schema": t.parameters}
                               for t in tools]
        resp = self._send(kwargs)

        usage = {}
        u = getattr(resp, "usage", None)
        if u is not None:
            usage = {k: getattr(u, k) for k in ("input_tokens", "output_tokens") if isinstance(getattr(u, k, None), int)}
        answered = getattr(resp, "model", "") or self.model
        blocks = resp.content or []
        text = "".join(b.text for b in blocks if getattr(b, "type", "") == "text")
        calls = tuple(ToolCall(id=b.id, name=b.name, arguments=dict(b.input or {}))
                      for b in blocks if getattr(b, "type", "") == "tool_use")
        reason = resp.stop_reason
        if reason == "refusal":
            sd = getattr(resp, "stop_details", None)
            cat = getattr(sd, "category", None) if sd else None
            return AgentTurn(text=text, tool_calls=(), stop="refusal", usage=usage, model_answered=answered,
                             detail=f"declined (category={cat})")
        if reason == "max_tokens":
            return AgentTurn(text=text, tool_calls=(), stop="max_tokens", usage=usage, model_answered=answered)
        if reason == "tool_use":
            return AgentTurn(text=text, tool_calls=calls, stop="tool_use", usage=usage, model_answered=answered)
        if reason == "end_turn":
            return AgentTurn(text=text, tool_calls=(), stop="complete", usage=usage, model_answered=answered)
        return AgentTurn(text=text, tool_calls=(), stop="other", usage=usage, model_answered=answered,
                         detail=f"unexpected stop_reason {reason}")


def _to_anthropic_messages(messages: list[dict]) -> list[dict]:
    out: list[dict] = []
    for m in messages:
        role = m["role"]
        if role == "tool":
            block = {"type": "tool_result", "tool_use_id": m["tool_call_id"], "content": m["content"]}
            prev = out[-1] if out else None
            if prev is not None and prev["role"] == "user" and isinstance(prev["content"], list) \
                    and prev["content"] and prev["content"][0]["type"] == "tool_result":
                prev["content"].append(block)
            else:
                out.append({"role": "user", "content": [block]})
        elif role == "assistant":
            blocks = []
            if m.get("content"):
                blocks.append({"type": "text", "text": m["content"]})
            for c in m.get("tool_calls") or []:
                blocks.append({"type": "tool_use", "id": c["id"], "name": c["name"], "input": c["arguments"]})
            out.append({"role": "assistant", "content": blocks or [{"type": "text", "text": "(no output)"}]})
        else:
            out.append({"role": "user", "content": m["content"]})
    return out
