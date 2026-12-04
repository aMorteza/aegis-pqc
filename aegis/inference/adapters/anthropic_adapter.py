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

from ..port import BasePort, ModelDescriptor, RawCompletion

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
