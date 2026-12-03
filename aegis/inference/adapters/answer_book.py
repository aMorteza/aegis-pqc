"""Answer-book adapter: a model run recorded as files, one answer per call.

For qualifying a model you can't reach through an API: for example Claude in the
desktop app, where an operator gives each request to a fresh agent and saves the
reply. Layout, per target:

    <answers>/<target>/01-propose_patch.request.json   written by Aegis: system, user, schema
    <answers>/<target>/01-propose_patch.json           the answer: the model's JSON, verbatim
                                                       (or {"__stop__": "refusal", "detail": "..."})

A call whose answer file is missing writes its request file and fails with
`awaiting_answer`, so the item HOLDs. Answer it and rerun: earlier calls replay
from their files, so every rerun is a full, deterministic replay, and the final run
is reproducible from the answer book alone. The report records this as provider
`answer-book`, which is not an API-run reference.
"""
from __future__ import annotations

import json
import os

from ..port import BasePort, ModelDescriptor, PortError, RawCompletion


class AnswerBookPort(BasePort):
    def __init__(self, directory: str, model: str = "unknown-model"):
        self.dir = directory
        self.model = model
        self.n = 0

    def describe(self) -> ModelDescriptor:
        return ModelDescriptor(provider="answer-book", model_requested=self.model,
                               adapter_version=f"answer-book-{self.ADAPTER_VERSION}")

    def _complete(self, op, system, user, schema_id, schema, effort) -> RawCompletion:
        self.n += 1
        stem = os.path.join(self.dir, f"{self.n:02d}-{op}")
        if not os.path.exists(stem + ".json"):
            os.makedirs(self.dir, exist_ok=True)
            with open(stem + ".request.json", "w", encoding="utf-8") as f:
                json.dump({"op": op, "effort": effort, "schema_id": schema_id, "system": system, "user": user,
                           "schema": schema}, f, indent=1)
            raise PortError("awaiting_answer", f"no answer yet for call {self.n} ({op})")
        with open(stem + ".json", encoding="utf-8") as f:
            text = f.read().strip()
        try:
            item = json.loads(text)
        except ValueError:
            item = None
        if isinstance(item, dict) and "__stop__" in item:
            return RawCompletion(text="", model_answered=self.model, stop=item["__stop__"], usage={},
                                 detail=item.get("detail", ""))
        return RawCompletion(text=text, model_answered=self.model, stop="complete", usage={})


def pending(answers: str) -> list[str]:
    """Request files that still have no answer, sorted."""
    out = []
    for d, _, files in os.walk(answers):
        for f in files:
            if f.endswith(".request.json") and not os.path.exists(os.path.join(d, f[:-len(".request.json")] + ".json")):
                out.append(os.path.join(d, f))
    return sorted(out)
