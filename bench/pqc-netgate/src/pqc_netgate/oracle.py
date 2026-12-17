"""Determinism gate: policy thresholds -> SHIP/HOLD verdict + canonical JSON.

Failure codes:
    MTU_FRAGMENTATION           max observed wire frames per message > policy
    DELIVERY_NON_DETERMINISTIC  verified-delivery ratio < policy
    JITTER_BUDGET_BREACHED      p99 one-way latency or jitter (p99 - p50) > policy
    STATE_DRIFT                 reordering, hash-chain mismatch, or accepted replay
    NO_WIRE_EVIDENCE            wire frames were not measured (dry-run): never SHIP
"""
from __future__ import annotations

import json
from typing import Any

SCHEMA = "pqc-netgate/determinism-verdict/v1"
CODES = ("MTU_FRAGMENTATION", "DELIVERY_NON_DETERMINISTIC", "JITTER_BUDGET_BREACHED", "STATE_DRIFT", "NO_WIRE_EVIDENCE")


def _fail(code: str, metric: str, observed: Any, limit: Any) -> dict:
    return {"code": code, "metric": metric, "observed": observed, "limit": limit}


def evaluate_mode(m: dict, policy: dict) -> dict:
    failures: list[dict] = []
    frames = m["wire"].get("max_frames_per_msg")
    if frames is None:
        failures.append(_fail("NO_WIRE_EVIDENCE", "max_wire_frames_per_msg", None, policy["max_wire_frames_per_msg"]))
    elif frames > policy["max_wire_frames_per_msg"]:
        failures.append(_fail("MTU_FRAGMENTATION", "max_wire_frames_per_msg", frames, policy["max_wire_frames_per_msg"]))

    if m["delivery_ratio"] < policy["min_delivery_ratio"]:
        failures.append(_fail("DELIVERY_NON_DETERMINISTIC", "delivery_ratio", m["delivery_ratio"], policy["min_delivery_ratio"]))

    p99 = m["latency_ms"].get("p99")
    if p99 is None or p99 > policy["max_p99_latency_ms"]:
        failures.append(_fail("JITTER_BUDGET_BREACHED", "p99_latency_ms", p99, policy["max_p99_latency_ms"]))
    jit = m.get("jitter_ms")
    if jit is None or jit > policy["max_jitter_ms"]:
        failures.append(_fail("JITTER_BUDGET_BREACHED", "jitter_ms", jit, policy["max_jitter_ms"]))

    if policy.get("state_order_preserved", True) and not m["state"]["order_preserved"]:
        failures.append(_fail("STATE_DRIFT", "state_order_preserved", False, True))

    return {
        "mode": m["mode"],
        "verdict": "HOLD" if failures else "SHIP",
        "failure_codes": sorted({f["code"] for f in failures}),
        "failures": failures,
        "metrics": m,
    }


def build_report(profile_name: str, profile: dict, mode_metrics: list[dict], env: dict,
                 candidate: str = "pqc_kem_bootstrap_mac") -> dict:
    """Top-level `verdict` gates the PQC migration candidate; every mode keeps its own verdict."""
    policy = profile["policy"]
    results = [evaluate_mode(m, policy) for m in mode_metrics]
    cand = next((r for r in results if r["mode"] == candidate), None)
    return {
        "schema": SCHEMA,
        "profile": profile_name,
        "link": profile["link"],
        "policy": policy,
        "policy_definitions": {
            "jitter_ms": "p99(one_way_latency) - p50(one_way_latency)",
            "one_way_latency": (
                "receiver CLOCK_MONOTONIC after verify - sender's scheduled send time (shared kernel clock; "
                "un-amortized run: session setup, handshake and rekey stalls count)"
                if (env.get("unamortized") or {}).get("latency_from") == "schedule" else
                "receiver CLOCK_MONOTONIC after verify - sender CLOCK_MONOTONIC before seal (shared kernel clock)"),
            "delivery_ratio": "authenticated, in-order-accepted frames / frames sent",
            "wire_frames": "IP frames per message counted from pcap on veth_s (post-netem)",
        },
        "environment": env,
        "candidate_mode": candidate,
        "verdict": cand["verdict"] if cand else "HOLD",
        "failure_codes": cand["failure_codes"] if cand else ["CANDIDATE_MISSING"],
        "verdicts": {r["mode"]: r["verdict"] for r in results},
        "modes": results,
    }


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, indent=2, separators=(",", ": ")) + "\n"


def _f(v: Any, nd: int = 2) -> str:
    if v is None:
        return "n/a"
    if isinstance(v, bool):
        return "yes" if v else "NO"
    if isinstance(v, float):
        return f"{v:.{nd}f}"
    return str(v)


def markdown_table(report: dict) -> str:
    rows = [
        ("Verdict", lambda r: f"**{r['verdict']}**"),
        ("Failure codes", lambda r: ", ".join(r["failure_codes"]) or "-"),
        ("Auth bytes / msg", lambda r: _f(r["metrics"]["auth_bytes"])),
        ("UDP payload B", lambda r: _f(r["metrics"]["datagram_bytes"])),
        ("Wire frames / msg (max)", lambda r: _f(r["metrics"]["wire"].get("max_frames_per_msg"))),
        ("Wire bytes / msg (mean)", lambda r: _f(r["metrics"]["wire"].get("mean_wire_bytes_per_msg"), 1)),
        ("Delivery ratio", lambda r: _f(r["metrics"]["delivery_ratio"], 4)),
        ("One-way p50 ms", lambda r: _f(r["metrics"]["latency_ms"].get("p50"))),
        ("One-way p99 ms", lambda r: _f(r["metrics"]["latency_ms"].get("p99"))),
        ("Jitter (p99-p50) ms", lambda r: _f(r["metrics"]["jitter_ms"])),
        ("RTT p99 ms", lambda r: _f(r["metrics"]["rtt_ms"].get("p99"))),
        ("Sign/MAC p99 us", lambda r: _f(r["metrics"]["sign_us"].get("p99"), 1)),
        ("Verify p99 us", lambda r: _f(r["metrics"]["verify_us"].get("p99"), 1)),
        ("State order preserved", lambda r: _f(r["metrics"]["state"]["order_preserved"])),
        ("Handshake bytes (one-time)", lambda r: _f((r["metrics"].get("handshake") or {}).get("bytes"))),
        ("Handshake ms (one-time)", lambda r: _f((r["metrics"].get("handshake") or {}).get("ms"))),
        ("Rekeys", lambda r: _f((r["metrics"].get("unamortized") or {}).get("rekeys"))),
        ("Rekey ms p50", lambda r: _f(((r["metrics"].get("unamortized") or {}).get("rekey_ms") or {}).get("p50"))),
        ("First message ms", lambda r: _f((r["metrics"].get("unamortized") or {}).get("first_message_ms"))),
    ]
    modes = report["modes"]
    head = "| Metric | " + " | ".join(r["mode"] for r in modes) + " |"
    sep = "|---|" + "---|" * len(modes)
    lines = [f"## pqc-netgate determinism gate — profile `{report['profile']}` — candidate `{report['candidate_mode']}` **{report['verdict']}**", "",
             f"Policy: `{json.dumps(report['policy'], sort_keys=True)}`", "", head, sep]
    for label, fn in rows:
        lines.append(f"| {label} | " + " | ".join(fn(r) for r in modes) + " |")
    if report["environment"].get("dry_run"):
        lines += ["", "> DRY RUN: loopback only, no netem, wire frames unmeasured -> HOLD(NO_WIRE_EVIDENCE) by design."]
    return "\n".join(lines) + "\n"
