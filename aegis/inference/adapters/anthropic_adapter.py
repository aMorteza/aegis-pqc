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
"""
from __future__ import annotations

from ..port import AgentTurn, BasePort, ModelDescriptor, RawCompletion, ToolCall, ToolSpec

DEFAULT_MODEL = "claude-opus-5-5"
FALLBACK_BETA = "server-side-fallback-2026-07-01"
PLATFORMS = ("anthropic", "bedrock", "vertex", "foundry")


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
                 fallbacks: bool = True, max_tokens: int = 16000, **client_kw):
        if platform not in PLATFORMS:
            raise ValueError(f"unknown platform {platform!r}")
        self.platform = platform
        default = ("anthropic." + DEFAULT_MODEL) if platform == "bedrock" else DEFAULT_MODEL
        self.model = model or default
        self.client = client or make_client(platform, **client_kw)
        self.fallbacks = fallbacks and platform == "anthropic"
        self.max_tokens = max_tokens

    def endpoint_host(self):
        # The SDK client knows its endpoint (api.anthropic.com, the Bedrock/Vertex/Foundry regional host, or a proxy).
        return getattr(self.client, "base_url", None)

    def describe(self) -> ModelDescriptor:
        return ModelDescriptor(provider=self.platform, model_requested=self.model,
                               adapter_version=f"anthropic-{self.ADAPTER_VERSION}")

    def _complete(self, op, system, user, schema_id, schema, effort) -> RawCompletion:
        kwargs = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "system": system,
            "messages": [{"role": "user", "content": user}],
            "output_config": {"effort": effort, "format": {"type": "json_schema", "schema": schema}},
        }
        if self.fallbacks:
            resp = self.client.beta.messages.create(betas=[FALLBACK_BETA], fallbacks="default", **kwargs)
        else:
            resp = self.client.messages.create(**kwargs)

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
            "output_config": {"effort": effort},
        }
        if tools is not None:
            kwargs["tools"] = [{"name": t.name, "description": t.description, "input_schema": t.parameters}
                               for t in tools]
        if self.fallbacks:
            resp = self.client.beta.messages.create(betas=[FALLBACK_BETA], fallbacks="default", **kwargs)
        else:
            resp = self.client.messages.create(**kwargs)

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
