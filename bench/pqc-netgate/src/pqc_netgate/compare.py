"""Cross-run comparison + diagnostics: link/protocol physics vs harness runtime noise.

    python -m pqc_netgate.compare out/ashland-n500 > out/ashland-n500/COMPARISON.md

Reads every <run>/determinism-verdict.json below the directory (run dir name =
"<profile>-<variant>"). Classification rules are fixed and printed with the output;
they only label failures, they never change a verdict.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

PHYSICS = "physics: link/protocol"
RUNTIME = "runtime noise"
UNRESOLVED = "unresolved tail"
HARNESS = "harness"

SPIKE_RATIO = 10.0       # crypto op p99 >= 10x its own p50 => scheduler/GC spike, not algorithm cost
SCHED_LATE_US = 1000.0   # sender woke > 1 ms late at p99 => host scheduling noise

RULES = f"""\
Classification rules (fixed before the runs; labels only, verdicts are untouched):
- `MTU_FRAGMENTATION` -> {PHYSICS} (payload exceeds one link MTU).
- `DELIVERY_NON_DETERMINISTIC` -> {PHYSICS}: fragment-loss amplification when frames/msg > 1, otherwise link loss.
- `JITTER_BUDGET_BREACHED`:
  - frames/msg > 1 -> {PHYSICS} (multi-fragment serialization/queueing);
  - p50 one-way latency already above the p99 ceiling -> {PHYSICS} (systematic per-message cost, e.g. signing time);
  - otherwise, sign or verify p99 >= {SPIKE_RATIO:g}x its p50, or sender wake-up lateness p99 > {SCHED_LATE_US:g} us -> {RUNTIME};
  - otherwise -> {UNRESOLVED}.
- `STATE_DRIFT` -> {PHYSICS} (reordering/replay at the protocol layer).
- `NO_WIRE_EVIDENCE` -> {HARNESS} (dry run, no pcap).
"""


def load_runs(root: Path) -> list[tuple[str, dict]]:
    runs = []
    for f in sorted(root.glob("*/determinism-verdict.json")):
        runs.append((f.parent.name, json.loads(f.read_text())))
    return runs


def _ratio(d: dict) -> float | None:
    p50, p99 = d.get("p50"), d.get("p99")
    if not p50 or p99 is None:
        return None
    return p99 / p50


def classify(failure: dict, m: dict, policy: dict) -> tuple[str, str]:
    code = failure["code"]
    frames = (m.get("wire") or {}).get("max_frames_per_msg")
    if code == "MTU_FRAGMENTATION":
        return PHYSICS, f"{frames} IP frames/msg"
    if code == "NO_WIRE_EVIDENCE":
        return HARNESS, "dry run"
    if code == "STATE_DRIFT":
        return PHYSICS, f"state={m['state']}"
    if code == "DELIVERY_NON_DETERMINISTIC":
        lost = m["n_sent"] - m["n_delivered"]
        why = f"fragment-loss amplification ({frames} frames/msg)" if frames and frames > 1 else "link loss"
        return PHYSICS, f"{lost}/{m['n_sent']} lost; {why}"
    if code == "JITTER_BUDGET_BREACHED":
        p50 = m["latency_ms"].get("p50")
        if frames and frames > 1:
            return PHYSICS, f"{frames} frames/msg serialization + queueing"
        if p50 is not None and p50 > policy["max_p99_latency_ms"]:
            return PHYSICS, f"p50 {p50} ms > ceiling {policy['max_p99_latency_ms']} ms (systematic)"
        sr, vr = _ratio(m.get("sign_us", {})), _ratio(m.get("verify_us", {}))
        late = (m.get("sched_late_us") or {}).get("p99")
        ev = []
        if sr is not None and sr >= SPIKE_RATIO:
            ev.append(f"sign p99/p50 = {sr:.0f}x")
        if vr is not None and vr >= SPIKE_RATIO:
            ev.append(f"verify p99/p50 = {vr:.0f}x")
        if late is not None and late > SCHED_LATE_US:
            ev.append(f"wake-up late p99 = {late:.0f} us")
        if ev:
            return RUNTIME, "; ".join(ev)
        return UNRESOLVED, f"p50 {p50} ms within ceiling; no spike signature"
    return UNRESOLVED, code


def _fmt(v, nd=2):
    if v is None:
        return "n/a"
    return f"{v:.{nd}f}" if isinstance(v, float) else str(v)


def verdict_table(runs: list[tuple[str, dict]]) -> list[str]:
    modes = [r["mode"] for r in runs[0][1]["modes"]] if runs else []
    out = ["| Run | Runtime | " + " | ".join(modes) + " | Candidate gate |",
           "|---|---|" + "---|" * len(modes) + "---|"]
    for name, rep in runs:
        rc = rep["environment"].get("runtime_controls") or {}
        rt = "gc off + pinned" if rc.get("gc_disable") and rc.get("pin_cpu") is not None else \
             "gc off" if rc.get("gc_disable") else "pinned" if rc.get("pin_cpu") is not None else "default"
        cells = []
        by = {r["mode"]: r for r in rep["modes"]}
        for mo in modes:
            r = by.get(mo)
            cells.append("-" if r is None else f"**{r['verdict']}**" + (f" ({', '.join(r['failure_codes'])})" if r["failure_codes"] else ""))
        out.append(f"| `{name}` | {rt} | " + " | ".join(cells) + f" | **{rep['verdict']}** |")
    return out


def diagnostics(runs: list[tuple[str, dict]]) -> tuple[list[str], dict]:
    out = ["| Run | Mode | Code | Metric | Observed | Limit | Class | Evidence |", "|---|---|---|---|---|---|---|---|"]
    counts: dict = {}
    for name, rep in runs:
        for r in rep["modes"]:
            for f in r["failures"]:
                cls, ev = classify(f, r["metrics"], rep["policy"])
                counts[cls] = counts.get(cls, 0) + 1
                out.append(f"| `{name}` | {r['mode']} | {f['code']} | {f['metric']} | {_fmt(f['observed'])} | "
                           f"{_fmt(f['limit'])} | {cls} | {ev} |")
    if len(out) == 2:
        out.append("| - | - | - | - | - | - | - | no failures |")
    return out, counts


def runtime_ab(runs: list[tuple[str, dict]], profile: str = "ot_substation") -> list[str]:
    sel = [(n, r) for n, r in runs if r["profile"] == profile]
    if len(sel) < 2:
        return []
    rows = [("Verdict", lambda m, r: r["verdict"]),
            ("Delivery", lambda m, r: _fmt(m["delivery_ratio"], 4)),
            ("One-way p50 ms", lambda m, r: _fmt(m["latency_ms"]["p50"])),
            ("One-way p99 ms", lambda m, r: _fmt(m["latency_ms"]["p99"])),
            ("Jitter ms", lambda m, r: _fmt(m["jitter_ms"])),
            ("Sign p50 / p99 us", lambda m, r: f"{_fmt(m['sign_us']['p50'], 1)} / {_fmt(m['sign_us']['p99'], 1)}"),
            ("Verify p50 / p99 us", lambda m, r: f"{_fmt(m['verify_us']['p50'], 1)} / {_fmt(m['verify_us']['p99'], 1)}"),
            ("Wake-up late p99 us", lambda m, r: _fmt((m.get("sched_late_us") or {}).get("p99"), 1))]
    modes = [r["mode"] for r in sel[0][1]["modes"]]
    head = "| Mode | Metric | " + " | ".join(f"`{n}`" for n, _ in sel) + " |"
    out = [head, "|---|---|" + "---|" * len(sel)]
    for mo in modes:
        for label, fn in rows:
            vals = []
            for _, rep in sel:
                r = next((x for x in rep["modes"] if x["mode"] == mo), None)
                vals.append("-" if r is None else fn(r["metrics"], r))
            out.append(f"| {mo} | {label} | " + " | ".join(vals) + " |")
    return out


def render(root: Path) -> str:
    runs = load_runs(root)
    if not runs:
        return f"No determinism-verdict.json found under {root}\n"
    diag, counts = diagnostics(runs)
    env = runs[0][1]["environment"]
    lines = [f"# pqc-netgate comparison — `{root.name}`", "",
             f"Host: `{env.get('platform')}` ({env.get('machine')}, {env.get('cpu_count')} CPUs), "
             f"Python {env.get('python')}, pqcrypto {env.get('pqcrypto')}, cryptography {env.get('cryptography')}.",
             "Thresholds: `profiles/links.json`, unchanged.", "",
             "## SHIP / HOLD", "", *verdict_table(runs), "",
             "## Failure diagnostics", "", RULES, *diag, "",
             "Totals: " + ", ".join(f"{k}: {v}" for k, v in sorted(counts.items())) if counts else "Totals: none", ""]
    ab = runtime_ab(runs)
    if ab:
        lines += ["## ot_substation: default vs runtime-controlled", "", *ab, ""]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    sys.stdout.write(render(Path(argv[0] if argv else "out")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
