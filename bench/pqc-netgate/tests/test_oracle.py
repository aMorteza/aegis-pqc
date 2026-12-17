"""Oracle verdict logic. Metric dicts here are synthetic test inputs only; they never reach out/."""
import json
from pathlib import Path

from pqc_netgate import oracle
from pqc_netgate.suite import dist, pct, rfc3550_jitter

PROFILES = json.loads((Path(__file__).parents[1] / "profiles" / "links.json").read_text())["profiles"]
POLICY = PROFILES["satcom_geo"]["policy"]


def metrics(mode="m", frames=1, delivery=0.995, p50=305.0, p99=330.0, order=True):
    return {"mode": mode, "delivery_ratio": delivery, "auth_bytes": 16, "datagram_bytes": 84,
            "latency_ms": {"p50": p50, "p99": p99}, "jitter_ms": None if p99 is None else p99 - p50,
            "rtt_ms": {"p99": 650.0}, "sign_us": {"p99": 5.0}, "verify_us": {"p99": 5.0},
            "state": {"order_preserved": order}, "wire": {"max_frames_per_msg": frames}, "handshake": None}


def codes(m):
    return oracle.evaluate_mode(m, POLICY)["failure_codes"]


def test_ship_when_all_within_budget():
    r = oracle.evaluate_mode(metrics(), POLICY)
    assert r["verdict"] == "SHIP" and r["failures"] == []


def test_each_failure_code():
    assert codes(metrics(frames=3)) == ["MTU_FRAGMENTATION"]
    assert codes(metrics(delivery=0.9)) == ["DELIVERY_NON_DETERMINISTIC"]
    assert codes(metrics(p99=2000.0)) == ["JITTER_BUDGET_BREACHED"]
    assert codes(metrics(order=False)) == ["STATE_DRIFT"]
    assert codes(metrics(frames=None)) == ["NO_WIRE_EVIDENCE"]


def test_zero_delivery_holds():
    m = metrics(delivery=0.0, p50=None, p99=None)
    assert set(codes(m)) == {"DELIVERY_NON_DETERMINISTIC", "JITTER_BUDGET_BREACHED"}


def test_boundaries_inclusive():
    assert codes(metrics(frames=1, delivery=POLICY["min_delivery_ratio"], p99=POLICY["max_p99_latency_ms"],
                         p50=POLICY["max_p99_latency_ms"] - POLICY["max_jitter_ms"])) == []


def test_report_candidate_gates_top_level():
    ms = [metrics("classical_ed25519"), metrics("naive_hybrid_mldsa65", frames=3),
          metrics("pqc_kem_bootstrap_mac")]
    rep = oracle.build_report("satcom_geo", PROFILES["satcom_geo"], ms, {"dry_run": False})
    assert rep["verdict"] == "SHIP"
    assert rep["verdicts"]["naive_hybrid_mldsa65"] == "HOLD"
    rep2 = oracle.build_report("satcom_geo", PROFILES["satcom_geo"], ms, {}, candidate="naive_hybrid_mldsa65")
    assert rep2["verdict"] == "HOLD"
    s = oracle.canonical_json(rep)
    assert json.loads(s) == rep and s == oracle.canonical_json(json.loads(s))  # canonical / stable
    md = oracle.markdown_table(rep)
    assert "| Metric | classical_ed25519 | naive_hybrid_mldsa65 | pqc_kem_bootstrap_mac |" in md


def test_dry_run_never_ships():
    ms = [metrics("pqc_kem_bootstrap_mac", frames=None)]
    rep = oracle.build_report("satcom_geo", PROFILES["satcom_geo"], ms, {"dry_run": True})
    assert rep["verdict"] == "HOLD" and "DRY RUN" in oracle.markdown_table(rep)


def test_profiles_match_spec():
    i, s, o = PROFILES["iot_lpwan"]["link"], PROFILES["satcom_geo"]["link"], PROFILES["ot_substation"]["link"]
    assert (i["mtu"], i["delay_ms"], i["jitter_ms"], i["loss_pct"], i["rate_kbit"]) == (512, 80, 5, 1.5, 64)
    assert (s["mtu"], s["delay_ms"], s["jitter_ms"], s["loss_pct"], s["rate_kbit"]) == (1280, 300, 10, 1.0, 512)
    assert (o["mtu"], o["delay_ms"], o["jitter_ms"], o["loss_pct"], o["rate_kbit"]) == (1280, 1, 0.2, 0.1, 10000)
    assert PROFILES["ot_substation"]["policy"]["max_p99_latency_ms"] == 5
    assert all(p["policy"]["max_wire_frames_per_msg"] == 1 for p in PROFILES.values())


def test_stats_helpers():
    xs = list(range(1, 101))
    assert pct(xs, 50) == 50 and pct(xs, 99) == 99 and pct([], 50) is None
    assert dist([])["p99"] is None
    assert rfc3550_jitter([10.0, 10.0, 10.0]) == 0.0
