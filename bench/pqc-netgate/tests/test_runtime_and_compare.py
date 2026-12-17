"""Runtime-determinism controls restore state; compare classifies failures. Synthetic dicts never reach out/."""
import gc
import os

import pytest

from pqc_netgate import compare, suite
from pqc_netgate.runner import runtime_controls

POLICY = {"max_wire_frames_per_msg": 1, "min_delivery_ratio": 0.996, "max_p99_latency_ms": 5, "max_jitter_ms": 1.8}


def test_gc_disable_restored():
    assert gc.isenabled()
    with runtime_controls(gc_disable=True) as rt:
        assert not gc.isenabled() and rt["gc_disabled"]
    assert gc.isenabled()


def test_gc_restored_on_error():
    with pytest.raises(RuntimeError):
        with runtime_controls(gc_disable=True):
            raise RuntimeError
    assert gc.isenabled()


@pytest.mark.skipif(not hasattr(os, "sched_setaffinity"), reason="Linux only")
def test_affinity_restored():
    before = os.sched_getaffinity(0)
    core = min(before)
    with runtime_controls(pin_cpu=core) as rt:
        assert os.sched_getaffinity(0) == {core} and rt["pinned_cpu"] == [core]
    assert os.sched_getaffinity(0) == before


def test_pin_unsupported_is_recorded_not_faked():
    if hasattr(os, "sched_setaffinity"):
        pytest.skip("platform supports affinity")
    with runtime_controls(pin_cpu=0) as rt:
        assert rt["pinned_cpu"] is None and rt["pin_supported"] is False


def test_pin_pair():
    assert suite.pin_pair(0, 4) == (0, 1)
    assert suite.pin_pair(3, 4) == (3, 0)
    assert suite.pin_pair(0, 1) == (0, 0)


def m(frames=1, p50=1.5, p99=6.0, sign=(5.0, 6.0), verify=(5.0, 6.0), late=50.0, sent=500, deliv=500):
    return {"wire": {"max_frames_per_msg": frames}, "latency_ms": {"p50": p50, "p99": p99},
            "sign_us": {"p50": sign[0], "p99": sign[1]}, "verify_us": {"p50": verify[0], "p99": verify[1]},
            "sched_late_us": {"p99": late}, "n_sent": sent, "n_delivered": deliv, "state": {}}


J = {"code": "JITTER_BUDGET_BREACHED"}


def test_classify_rules():
    assert compare.classify({"code": "MTU_FRAGMENTATION"}, m(frames=3), POLICY)[0] == compare.PHYSICS
    assert "amplification" in compare.classify({"code": "DELIVERY_NON_DETERMINISTIC"}, m(frames=3, deliv=480), POLICY)[1]
    assert compare.classify(J, m(frames=3), POLICY)[0] == compare.PHYSICS
    assert compare.classify(J, m(p50=11.0, p99=12.0), POLICY)[0] == compare.PHYSICS        # systematic cost
    assert compare.classify(J, m(sign=(20.0, 2200.0)), POLICY)[0] == compare.RUNTIME        # spike signature
    assert compare.classify(J, m(late=3000.0), POLICY)[0] == compare.RUNTIME
    assert compare.classify(J, m(), POLICY)[0] == compare.UNRESOLVED


def test_compare_renders_real_dry_runs(tmp_path):
    root = tmp_path / "cmp"
    for variant, extra in (("default", []), ("gc-pinned", ["--gc-disable", "--pin-cpu", "0"])):
        suite.main(["--dry-run", "--profile", "ot_substation", "--n", "20", "--interval-ms", "5",
                    "--out", str(root / f"ot_substation-{variant}"), *extra])
    md = compare.render(root)
    assert "| `ot_substation-default` | default |" in md
    assert "| `ot_substation-gc-pinned` | gc off + pinned |" in md
    assert "NO_WIRE_EVIDENCE" in md and compare.HARNESS in md
    assert "## ot_substation: default vs runtime-controlled" in md
