"""The agent loop inside the orchestrator: per-turn leaves, tree binding, late-check retries, summary.

The wire-contract (side-channel) late check needs a function that emitted a classical signature into a dict field
before the patch; the `wrapper` fixture has none (its signer returns bytes, its service builds a string), so these
tests use `decoy_hmac`, whose recorded 2026-12-02 re-run patch is a side-channel hybrid that passes the applier and
the existing tests (see tests/test_wire_contract.py). The fixture's reference is staged, so items run staged: the
side-channel check runs before the rollout-shape check, and the snapshot restored between attempts holds the helper."""
import importlib.util
import json
import os
from pathlib import Path

import pytest

import _qualify_helpers as qh
import test_remediate as tr
from aegis import scope as scopes
from aegis.inference.adapters import RecordedPort
from aegis.inference.adapters.recorded_agent import RecordedAgentAdapter
from aegis.remediate.agent_loop import AgentLoopPort
from aegis.remediate.orchestrator import Budgets, Orchestrator
from aegis.sandbox import SandboxRunner

ROOT = Path(__file__).parent.parent
NAME = "decoy_hmac"
BEFORE = os.path.join(tr.FIX, NAME, "before")
BOOK = ROOT / "bench" / "qualification" / "2026-12-02-opus-5.5-in-app-rerun" / "answers" / NAME

pytest.importorskip("jsonschema")


def _work_item():
    (w,) = tr.items_for(NAME)
    return w


def side_channel_patch(wid):
    p = json.loads((BOOK / "01-propose_patch.json").read_text())
    p["work_item"] = wid
    return p


def good_patch(wid):
    """The reference (staged) patch, before -> after without the rollout helper Aegis installs itself."""
    p, _, _ = qh.reference_script(NAME)
    assert p["work_item"] == wid
    return p


def strong_tests(wid):
    _, t, _ = qh.reference_script(NAME)
    assert t["work_item"] == wid
    return t


def submit(name, args):
    return {"tool_calls": [{"name": name, "arguments": args}], "stop": "tool_use", "usage": {"input_tokens": 5}}


def orchestrate(tmp_path, port, attempts=4):
    o = Orchestrator(port, SandboxRunner(backend="none"), Budgets(patch_attempts=attempts, test_attempts=3),
                     allow_unsandboxed=True, scope=scopes.load(scopes.QUALIFICATION_SCOPE), rollout="staged")
    rec = o.run(BEFORE, str(tmp_path / "out"))
    (it,) = rec["items"]
    return rec, it


def test_off_path_side_channel_holds_without_retry(tmp_path):
    """Single-shot port (no retries_late_checks): the first late-check failure HOLDs, budget left or not."""
    w = _work_item()
    rec, it = orchestrate(tmp_path, RecordedPort([side_channel_patch(w.id)], model="recorded"), attempts=4)
    assert it["verdict"].startswith("HOLD - wire contract: billing/receipts.py:")
    states = [t["state"] for t in it["transitions"]]
    assert "RETRY" not in states and states[-2:] == ["PATCHED", "HOLD"]
    assert it["transitions"][-1]["note"] == "wire contract: 1 side-channel hybrid site(s)"
    assert it["attempts"] == 1
    assert "agent" not in it  # the run record gains no key off the loop path


def test_late_check_retry_then_ship(tmp_path, aegis_home):
    w = _work_item()
    turns = [submit("submit_patch", side_channel_patch(w.id)),
             submit("submit_patch", good_patch(w.id)),
             submit("submit_tests", strong_tests(w.id)),
             submit("submit_description", dict(tr.PR_DESC))]
    port = AgentLoopPort(RecordedAgentAdapter(turns, model="recorded-agent"))
    rec, it = orchestrate(tmp_path, port)
    assert it["verdict"] == "SHIP", it["transitions"]
    retries = [t for t in it["transitions"] if t["state"] == "RETRY"]
    assert retries and retries[0]["note"].startswith("HOLD - wire contract")
    assert it["attempts"] == 2 and it["patch_source"] == "model"
    assert it["wire_contract"] == {"checked": True, "side_channel": []}
    assert it["findings_left"] == []
    assert it["agent"]["retries"] >= 1 and it["agent"]["submits"] == 4
    assert "error" not in it["pr"], it["pr"]
    b = it["bundle"]
    assert len(it["inference"]) == b["inference_leaf_count"] == 4
    assert [(i["op"], i["phase"]) for i in it["inference"]] == [
        ("agent_turn", "patch"), ("agent_turn", "patch"), ("agent_turn", "tests"), ("agent_turn", "describe")]
    assert it["inference"][1]["feedback_sha3"] is not None
    spec = importlib.util.spec_from_file_location("aegis_verify", ROOT / "tools" / "aegis-verify.py")
    verifier = importlib.util.module_from_spec(spec); spec.loader.exec_module(verifier)
    record = json.loads((tmp_path / "out" / "tree" / ".aegis" / "attestations" / f"{w.id}.json").read_text())
    ok, checks = verifier.verify_bundle(record, {aegis_home["bundle"]})
    assert ok and checks["inference_leaf_count_matches"] and checks["merkle_root_recomputed_matches"], checks
    # The shipped tree carries the good patch only: no residue of the rejected side-channel patch.
    src = (tmp_path / "out" / "tree" / "billing" / "receipts.py").read_text()
    assert "sig_ml_dsa_65" not in src
    assert src == (Path(tr.FIX) / NAME / "after" / "billing" / "receipts.py").read_text()


def test_late_check_retries_stop_at_patch_budget(tmp_path):
    w = _work_item()
    attempts = 3
    turns = [submit("submit_patch", side_channel_patch(w.id)) for _ in range(attempts)]
    port = AgentLoopPort(RecordedAgentAdapter(turns, model="recorded-agent"))
    rec, it = orchestrate(tmp_path, port, attempts=attempts)
    assert it["verdict"].startswith("HOLD - wire contract"), it["transitions"]
    assert it["attempts"] == attempts
    retries = [t for t in it["transitions"] if t["state"] == "RETRY"]
    assert len(retries) == attempts - 1
    assert it["agent"]["retries"] == attempts - 1
    assert it["transitions"][-1] == {"state": "HOLD", "attempt": attempts,
                                     "note": "wire contract: 1 side-channel hybrid site(s)"}
    # HOLD restores the pristine tree.
    assert (tmp_path / "out" / "tree" / "billing" / "receipts.py").read_text() == \
        (Path(BEFORE) / "billing" / "receipts.py").read_text()


def test_retry_restores_post_helper_tree_exactly(tmp_path, monkeypatch):
    """Between attempts the tree is exactly the post-helper snapshot: files the rejected patch added are gone."""
    w = _work_item()
    sc = side_channel_patch(w.id)
    extra = "--- /dev/null\n+++ b/billing/pq_extra.py\n@@ -0,0 +1 @@\n+X = 1\n"
    sc["diff"] = sc["diff"] + extra
    sc["touches"] = sc["touches"] + ["billing/pq_extra.py"]
    turns = [submit("submit_patch", sc), submit("submit_patch", good_patch(w.id)),
             submit("submit_tests", strong_tests(w.id)), submit("submit_description", dict(tr.PR_DESC))]
    port = AgentLoopPort(RecordedAgentAdapter(turns, model="recorded-agent"))
    seen = []
    real = AgentLoopPort.propose_patch

    def spy(self, req):
        tree = self._explorer.root
        seen.append((os.path.exists(os.path.join(tree, "billing", "pq_extra.py")),
                     os.path.exists(os.path.join(tree, "billing", "aegis_pqc_rollout.py")),
                     Path(tree, "billing", "receipts.py").read_text()))
        return real(self, req)
    monkeypatch.setattr(AgentLoopPort, "propose_patch", spy)
    rec, it = orchestrate(tmp_path, port)
    assert it["verdict"] == "SHIP", it["transitions"]
    pristine = (Path(BEFORE) / "billing" / "receipts.py").read_text()
    assert seen == [(False, True, pristine), (False, True, pristine)]
    assert not (tmp_path / "out" / "tree" / "billing" / "pq_extra.py").exists()


def test_rule_first_patch_failing_a_late_check_is_not_retried_and_not_credited(tmp_path, monkeypatch):
    """Ruling 2: a late-check retry skips the rule-first template (it already failed that check), and the patch that
    ships after the retry is labelled as the model's, not the template's. The template here is stubbed: it promotes
    the side-channel patch through the normal guards, as _rule_attempt does with a real candidate."""
    w = _work_item()
    calls = []

    def fake_rule(self, tree, wi, it, cmd, guard):
        # A rule attempt consumes no patch attempt: re-trying it on a late-check retry would never terminate.
        assert not calls, "rule-first template re-tried on a late-check retry"
        calls.append(it.attempts)
        got, _, _ = self._try_patch(tree, wi, it, cmd, guard, side_channel_patch(wi.id))
        assert got is not None
        it.patch_source = "rule:fake"
        return got
    monkeypatch.setattr(Orchestrator, "_rule_attempt", fake_rule)
    turns = [submit("submit_patch", good_patch(w.id)), submit("submit_tests", strong_tests(w.id)),
             submit("submit_description", dict(tr.PR_DESC))]
    port = AgentLoopPort(RecordedAgentAdapter(turns, model="recorded-agent"))
    o = Orchestrator(port, SandboxRunner(backend="none"), Budgets(patch_attempts=2, test_attempts=3),
                     allow_unsandboxed=True, scope=scopes.load(scopes.QUALIFICATION_SCOPE), rollout="staged",
                     rule_first=True)
    (it,) = o.run(BEFORE, str(tmp_path / "out"))["items"]
    assert it["verdict"] == "SHIP", it["transitions"]
    assert calls == [0]
    retries = [t for t in it["transitions"] if t["state"] == "RETRY"]
    assert len(retries) == 1 and retries[0]["note"].startswith("HOLD - wire contract") and retries[0]["attempt"] == 0
    assert it["patch_source"] == "model" and it["attempts"] == 1
    assert len(it["inference"]) == it["bundle"]["inference_leaf_count"] == 3
