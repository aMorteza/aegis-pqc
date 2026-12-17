"""Un-amortized runs: cold start and Mode C rekeys over real loopback UDP (no root, no netem)."""
import json
from argparse import Namespace

import pytest

from pqc_netgate import crypto_modes as cm
from pqc_netgate import runner, suite
from pqc_netgate.frame import make_frame


def test_unamortized_args():
    assert suite.unamortized_args(Namespace(cold_start=False, rekey_every=0)) == []
    assert suite.unamortized_args(Namespace(cold_start=True, rekey_every=25)) == ["--cold-start", "--rekey-every", "25"]


def test_open_any_tries_new_then_previous_key():
    old, new = cm.KemBootstrapMAC(b"\x01" * 32), cm.KemBootstrapMAC(b"\x02" * 32)
    sealer_old, sealer_new = cm.KemBootstrapMAC(b"\x01" * 32), cm.KemBootstrapMAC(b"\x02" * 32)
    late = sealer_old.seal(make_frame(9, b"\x00" * 32, 1))        # sealed before the rekey, still in flight
    fresh = sealer_new.seal(make_frame(10, b"\x00" * 32, 2))
    assert runner.open_any([new, old], fresh).seq_no == 10
    assert runner.open_any([new, old], late).seq_no == 9
    with pytest.raises(cm.ReplayError):
        runner.open_any([new, old], fresh)                        # replay judged by the key that authenticates it
    with pytest.raises(cm.AuthError):
        runner.open_any([new, old], cm.KemBootstrapMAC(b"\x03" * 32).seal(make_frame(11, b"\x00" * 32, 3)))


def test_loopback_cold_start_with_rekeys(tmp_path):
    rc = suite.main(["--dry-run", "--profile", "ot_substation", "--n", "30", "--interval-ms", "5",
                     "--cold-start", "--rekey-every", "10", "--out", str(tmp_path)])
    rep = json.loads((tmp_path / "determinism-verdict.json").read_text())
    assert rc == 3 and rep["environment"]["unamortized"] == {"cold_start": True, "rekey_every": 10, "rekey_async": False,
                                                             "latency_from": "schedule"}
    assert "scheduled send time" in rep["policy_definitions"]["one_way_latency"]
    by = {r["mode"]: r["metrics"] for r in rep["modes"]}
    c = by[cm.KemBootstrapMAC.name]
    assert c["unamortized"]["rekeys"] == 2 and c["unamortized"]["rekey_bytes_total"] > 2 * (cm.CH_LEN + cm.SH_LEN)
    assert c["delivery_ratio"] == 1.0 and c["state"]["auth_failures"] == 0 and c["state"]["order_preserved"]
    assert by[cm.ClassicalEd25519.name]["unamortized"]["rekeys"] == 0      # only Mode C has a session to rekey
    assert all(m["unamortized"]["first_message_ms"] is not None for m in by.values())


def test_loopback_async_rekey_keeps_sealing_with_old_key(tmp_path):
    rc = suite.main(["--dry-run", "--profile", "ot_substation", "--n", "40", "--interval-ms", "2",
                     "--rekey-every", "10", "--rekey-async", "--out", str(tmp_path)])
    rep = json.loads((tmp_path / "determinism-verdict.json").read_text())
    assert rc == 3 and rep["environment"]["unamortized"]["rekey_async"] is True
    c = {r["mode"]: r["metrics"] for r in rep["modes"]}[cm.KemBootstrapMAC.name]
    assert 1 <= c["unamortized"]["rekeys"] <= 3                     # one handshake in flight at a time
    assert c["delivery_ratio"] == 1.0 and c["state"]["auth_failures"] == 0 and c["state"]["replays_rejected"] == 0
