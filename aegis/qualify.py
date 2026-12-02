"""Model qualification (remediation v1 spec §8).

Runs the remediation pipeline on a fixed set of fixtures (and optionally real
repositories) with one model, then reports how often it reached a signed SHIP,
how many attempts it needed, what it cost in tokens, and why it held.
Run it against a client's model before every pilot."""
from __future__ import annotations

import datetime
import json
import os
from collections import Counter
from dataclasses import asdict

from .remediate.orchestrator import Budgets, Orchestrator

DEFAULT_FIXTURES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                "tests", "fixtures", "remediation")


def discover(fixtures_dir: str) -> list[tuple[str, str]]:
    """[(name, path-to-before-tree)] for every fixture directory containing before/."""
    out = []
    for name in sorted(os.listdir(fixtures_dir)):
        before = os.path.join(fixtures_dir, name, "before")
        if os.path.isdir(before):
            out.append((name, before))
    return out


def qualify(port_factory, targets: list[tuple[str, str]], out_dir: str, sandbox, budgets: Budgets | None = None,
            allow_unsandboxed: bool = False, **orchestrator_options) -> dict:
    """port_factory(name) -> InferencePort. A fresh port per target keeps runs independent."""
    os.makedirs(out_dir, exist_ok=True)
    rows, holds, model = [], Counter(), None
    for name, path in targets:
        port = port_factory(name)
        model = model or asdict(port.describe())
        rec = Orchestrator(port, sandbox, budgets, allow_unsandboxed=allow_unsandboxed, **orchestrator_options).run(
            path, os.path.join(out_dir, name))
        for it in rec["items"]:
            shipped = it["verdict"] == "SHIP"
            if not shipped:
                holds[_reason(it["verdict"])] += 1
            rows.append({"target": name, "item": it["id"], "policy": it["policy"], "shipped": shipped,
                         "verdict": it["verdict"], "patch_attempts": it["attempts"],
                         "test_attempts": it["test_attempts"], "mutants": len(it["mutants"]),
                         "equivalent": len((it["gate"] or {}).get("equivalent_mutants", [])), **it["usage"]})
        if not rec["items"]:
            holds["no supported work items"] += 1
            rows.append({"target": name, "item": None, "shipped": False, "verdict": "no supported work items"})
    items = [r for r in rows if r["item"]]
    n = len(items)
    report = {
        "tool": "aegis-pqc", "kind": "qualification-report",
        "generated_utc": datetime.datetime.now(datetime.UTC).isoformat(),
        "model": model, "targets": len(targets), "items": n,
        "shipped": sum(r["shipped"] for r in items),
        "pass_rate": round(sum(r["shipped"] for r in items) / n, 3) if n else 0.0,
        "mean_patch_attempts": round(sum(r["patch_attempts"] for r in items) / n, 2) if n else 0.0,
        "mean_test_attempts": round(sum(r["test_attempts"] for r in items) / n, 2) if n else 0.0,
        "tokens_per_item": round(sum(r["input_tokens"] + r["output_tokens"] for r in items) / n) if n else 0,
        "hold_reasons": dict(holds.most_common()),
        "rows": rows,
    }
    with open(os.path.join(out_dir, "qualification-report.json"), "w") as f:
        json.dump(report, f, indent=2)
    return report


def _reason(verdict: str) -> str:
    v = verdict.removeprefix("HOLD - ")
    return v.split(":")[0] if ":" in v else v


def summary(report: dict) -> str:
    m = report["model"] or {}
    lines = [f"Model: {m.get('provider')} / {m.get('model_requested')}",
             f"Pass rate: {report['shipped']}/{report['items']} items shipped ({report['pass_rate']:.0%})",
             (f"Mean attempts: patch {report['mean_patch_attempts']}, tests {report['mean_test_attempts']}"
              f" | tokens per item: {report['tokens_per_item']}")]
    for k, v in report["hold_reasons"].items():
        lines.append(f"  HOLD {k}: {v}")
    for r in report["rows"]:
        lines.append(f"  {r['target']:<16} {r['item']!s:<12} {r['verdict']}")
    return "\n".join(lines)
