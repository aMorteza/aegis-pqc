"""Fleet claim ledger kinds: claim, item_result, code_shipped (fleet claim design, "Ledger and state")."""
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(__file__))
from _fleet_helpers import ACTOR, make_env  # noqa: E402
from aegis.fleet import ledger as L  # noqa: E402
from aegis.fleet.manifest import Service  # noqa: E402
from aegis.fleet.planner import plan  # noqa: E402
from aegis.fleet.state import active_claims, epoch, state_from_ledger  # noqa: E402

HEAD = "a" * 40
EXP = "2026-12-10T12:00:00"


def _svc(sid="sig"):
    return Service(id=sid, repo=f"/nonexistent/{sid}.git", path=".", language="Python", roles=frozenset({"verifier"}),
                   signer_ed25519_public_keys=(), max_signature_lifetime_s=0, external_verifiers="none",
                   self_verifies=False, mode_config=None, peer_keys_config=None)


def _fleet():
    from _fleet_helpers import ledger_fleet
    return ledger_fleet(["w"], ["o"], {"sig": _svc()})


def _e(seq, kind, data):
    return {"seq": seq, "kind": kind, "data": data, "at_utc": "2026-12-10T08:00:00"}


CLAIM = {"service": "sig", "claim_id": "c1", "holder_id": "h1", "head": HEAD, "items": ["wi-a", "wi-b"],
         "not_ready": [], "expires_utc": EXP}
NOW = epoch(EXP) - 60


def test_claim_active_until_code_shipped():
    st = state_from_ledger([_e(1, "claim", CLAIM)], _fleet())
    assert set(active_claims(st, NOW)) == {"c1"}
    shipped = {"service": "sig", "claim_id": "c1", "head": HEAD, "items": [{"item": "wi-a", "bundle_sha3": "0" * 64}]}
    st = state_from_ledger([_e(1, "claim", CLAIM), _e(2, "code_shipped", shipped)], _fleet())
    assert active_claims(st, NOW) == {}
    assert st.code_shipped == {"sig": HEAD}


def test_claim_ended_by_hold_with_claim_id():
    hold = {"service": "sig", "reasons": ["wi-b: HOLD - refusal"], "head": HEAD, "claim_id": "c1"}
    st = state_from_ledger([_e(1, "claim", CLAIM), _e(2, "hold", hold)], _fleet())
    assert active_claims(st, NOW) == {}
    assert st.holds["sig"]["head"] == HEAD


def test_claim_expires():
    st = state_from_ledger([_e(1, "claim", CLAIM)], _fleet())
    assert active_claims(st, epoch(EXP) + 1) == {}


def test_item_results_folded():
    r = lambda seq, item, v: _e(seq, "item_result", {"service": "sig", "claim_id": "c1", "item": item, "head": HEAD,
                                                     "verdict": v, "attempt": 1, "run_record_sha3": "1" * 64})
    st = state_from_ledger([_e(1, "claim", CLAIM), r(2, "wi-a", "SHIP"), r(3, "wi-b", "HOLD - refusal")], _fleet())
    assert st.item_results[("sig", "c1")] == {"wi-a": "SHIP", "wi-b": "HOLD - refusal"}


def test_code_shipped_clears_hold():
    hold = {"service": "sig", "reasons": ["x"], "head": HEAD}
    shipped = {"service": "sig", "claim_id": "c2", "head": "b" * 40, "items": []}
    st = state_from_ledger([_e(1, "hold", hold), _e(2, "code_shipped", shipped)], _fleet())
    assert "sig" not in st.holds


def test_planner_no_code_action_when_shipped():
    fleet = _fleet()
    before = plan(fleet, state_from_ledger([], fleet), NOW)
    assert any(a.kind == "code" and a.service == "sig" for a in before)
    shipped = {"service": "sig", "claim_id": "c1", "head": HEAD, "items": []}
    after = plan(fleet, state_from_ledger([_e(1, "code_shipped", shipped)], fleet), NOW)
    assert not any(a.kind == "code" and a.service == "sig" for a in after)


def test_ledger_accepts_new_writer_kinds(tmp_path, monkeypatch):
    fleet, led = make_env(tmp_path, monkeypatch, services={"sig": _svc()})
    led.append("claim", CLAIM, ACTOR)
    led.append("item_result", {"service": "sig", "claim_id": "c1", "item": "wi-a", "head": HEAD, "verdict": "SHIP",
                               "attempt": 1, "run_record_sha3": "1" * 64, "bundle_sha3": "2" * 64}, ACTOR)
    led.append("code_shipped", {"service": "sig", "claim_id": "c1", "head": HEAD,
                                "items": [{"item": "wi-a", "bundle_sha3": "2" * 64}]}, ACTOR)
    led.verify()
    path = os.path.join(led.fleet_dir if hasattr(led, "fleet_dir") else str(tmp_path / "fleet"), L.LEDGER_FILE)
    doc = json.loads(open(path, encoding="utf-8").read())
    entries = doc["entries"] if isinstance(doc, dict) else doc
    for e in entries:
        if e["kind"] == "item_result":
            e["data"]["verdict"] = "HOLD - refusal"
    open(path, "w", encoding="utf-8").write(json.dumps(doc))
    with pytest.raises(L.LedgerError):
        L.Ledger(str(tmp_path / "fleet"), fleet).verify()
