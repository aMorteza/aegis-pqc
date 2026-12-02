"""Recorded adapter: replays scripted responses. Used by tests and by offline
replay of a past run (same prompts in, same proposals out), never in production."""
from __future__ import annotations

import json

from ..port import BasePort, ModelDescriptor, RawCompletion


class RecordedPort(BasePort):
    """script: list of responses consumed in order. Each item is either a dict
    (returned as JSON), a str (returned verbatim), or {"__stop__": "refusal"|"max_tokens"|"other"}."""

    def __init__(self, script, model: str = "recorded-model", model_answered: str | None = None):
        self.script = list(script)
        self.model = model
        self.model_answered = model_answered or model
        self.calls: list[dict] = []

    def describe(self) -> ModelDescriptor:
        return ModelDescriptor(provider="recorded", model_requested=self.model,
                               adapter_version=f"recorded-{self.ADAPTER_VERSION}")

    def _complete(self, op, system, user, schema_id, schema, effort) -> RawCompletion:
        self.calls.append({"op": op, "system": system, "user": user, "schema_id": schema_id, "effort": effort})
        if not self.script:
            raise RuntimeError("recorded script exhausted")
        item = self.script.pop(0)
        if isinstance(item, dict) and "__stop__" in item:
            return RawCompletion(text="", model_answered=self.model_answered, stop=item["__stop__"], usage={},
                                 detail=item.get("detail", ""))
        text = item if isinstance(item, str) else json.dumps(item)
        return RawCompletion(text=text, model_answered=self.model_answered, stop="complete", usage={})
