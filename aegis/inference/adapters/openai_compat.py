"""OpenAI-compatible adapter: self-hosted models (vLLM, Ollama, LM Studio) or any
endpoint that speaks the Chat Completions API with JSON-Schema response formats.
This is the fallback path for partners who cannot use a Claude platform.

Standard library HTTP only; the transport is injectable for tests."""
from __future__ import annotations

import json
import os
import urllib.request

from ..port import BasePort, ModelDescriptor, RawCompletion


def _urllib_transport(url: str, headers: dict, body: dict, timeout: float) -> dict:
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as r:  # URL comes from operator config
        return json.loads(r.read())


class OpenAICompatPort(BasePort):
    def __init__(self, base_url: str, model: str, api_key_env: str = "AEGIS_OPENAI_COMPAT_API_KEY",
                 transport=None, timeout: float = 600.0, max_tokens: int = 16000):
        if not base_url.startswith(("https://", "http://127.0.0.1", "http://localhost")):
            raise ValueError("base_url must be https, or http on localhost")
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.api_key = os.environ.get(api_key_env, "")
        self.transport = transport or _urllib_transport
        self.timeout = timeout
        self.max_tokens = max_tokens

    def endpoint_host(self):
        return self.base_url

    def describe(self) -> ModelDescriptor:
        return ModelDescriptor(provider="openai-compatible", model_requested=self.model,
                               adapter_version=f"openai-compat-{self.ADAPTER_VERSION}")

    def _complete(self, op, system, user, schema_id, schema, effort) -> RawCompletion:
        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        body = {
            "model": self.model,
            "max_tokens": self.max_tokens,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
            "response_format": {"type": "json_schema",
                                "json_schema": {"name": schema_id.replace(".", "_"), "strict": True, "schema": schema}},
        }
        r = self.transport(f"{self.base_url}/chat/completions", headers, body, self.timeout)
        choice = (r.get("choices") or [{}])[0]
        msg = choice.get("message") or {}
        usage = {k: v for k, v in (r.get("usage") or {}).items() if k in ("prompt_tokens", "completion_tokens")}
        answered = r.get("model") or self.model
        if msg.get("refusal"):
            return RawCompletion(text="", model_answered=answered, stop="refusal", usage=usage, detail="declined")
        finish = choice.get("finish_reason")
        if finish == "length":
            return RawCompletion(text="", model_answered=answered, stop="max_tokens", usage=usage)
        if finish not in ("stop", None):
            return RawCompletion(text=msg.get("content") or "", model_answered=answered, stop="other", usage=usage,
                                 detail=f"unexpected finish_reason {finish}")
        return RawCompletion(text=msg.get("content") or "", model_answered=answered, stop="complete", usage=usage)
