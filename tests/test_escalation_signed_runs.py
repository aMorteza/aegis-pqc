"""Signed run records (AEGIS-RUN-v1), replayable live transcripts and HOLD escalation."""
import hashlib
import json

import pytest

import test_agent_loop_orchestrator as ta
import test_remediate as tr
from aegis import escalation, runrecord
from aegis.cli import main
from aegis.fleet.forge import FakeForge
from aegis.holds import explain_hold
from aegis.inference.adapters import RecordedPort
from aegis.inference.adapters.recorded_agent import RecordedAgentAdapter
from aegis.remediate.agent_loop import AgentLoopPort
from aegis.remediate.orchestrator import Budgets, Orchestrator
from aegis.sandbox import SandboxRunner
from aegis import scope as scopes

pytest.importorskip("jsonschema")


def _retry_then_ship(wid):
    return [ta.submit("submit_patch", ta.side_channel_patch(wid)), ta.submit("submit_patch", ta.good_patch(wid)),
            ta.submit("submit_tests", ta.strong_tests(wid)), ta.submit("submit_description", dict(tr.PR_DESC))]


def _orch(port):
    return Orchestrator(port, SandboxRunner(backend="none"), Budgets(patch_attempts=4, test_attempts=3),
                        allow_unsandboxed=True, scope=scopes.load(scopes.QUALIFICATION_SCOPE), rollout="staged")


def _run(tmp_path, port, name="out"):
    o = _orch(port)
    rec = o.run(ta.BEFORE, str(tmp_path / name))
    return o, rec, rec["items"][0]


def _hold_run(tmp_path, name="out"):
    w = ta._work_item()
    return _run(tmp_path, RecordedPort([ta.side_channel_patch(w.id)], model="recorded"), name)


# ------------------------------------------------------------------ transcripts

def test_live_agent_run_saves_a_transcript_that_replays_to_the_same_result(tmp_path, aegis_home):
    w = ta._work_item()
    _, rec, it = _run(tmp_path, AgentLoopPort(RecordedAgentAdapter(_retry_then_ship(w.id), model="live-model")))
    assert it["verdict"] == "SHIP", it["transitions"]
    path = tmp_path / "out" / "agent-transcript.json"
    data = path.read_bytes()
    meta = rec["agent_transcript"]
    assert meta["status"] == "saved" and meta["turns"] == 4
    assert meta["sha3_256"] == hashlib.sha3_256(data).hexdigest()
    doc = json.loads(data)
    assert doc["model"] == "live-model"
    assert any(c.get("expect_result_sha3") for t in doc["turns"] for c in t["tool_calls"])  # feedback was hashed

    _, rec2, it2 = _run(tmp_path, AgentLoopPort(RecordedAgentAdapter.from_file(str(path))), "replay")
    assert it2["verdict"] == "SHIP", it2["transitions"]
    assert it2["bundle"]["subject"]["head"]["tree_sha3"] == it["bundle"]["subject"]["head"]["tree_sha3"]
    assert [t["state"] for t in it2["transitions"]] == [t["state"] for t in it["transitions"]]


def test_tampered_transcript_holds_on_replay_divergence(tmp_path):
    w = ta._work_item()
    _run(tmp_path, AgentLoopPort(RecordedAgentAdapter(_retry_then_ship(w.id), model="live-model")))
    path = tmp_path / "out" / "agent-transcript.json"
    doc = json.loads(path.read_text())
    call = next(c for t in doc["turns"] for c in t["tool_calls"] if c.get("expect_result_sha3"))
    call["expect_result_sha3"] = "0" * 64
    path.write_text(json.dumps(doc))
    _, _, it = _run(tmp_path, AgentLoopPort(RecordedAgentAdapter.from_file(str(path))), "replay")
    assert it["verdict"].startswith("HOLD"), it["verdict"]
    assert explain_hold(it["verdict"])["kind"] == "replay", it["verdict"]


def test_single_shot_run_says_no_transcript(tmp_path):
    _, rec, _ = _hold_run(tmp_path)
    assert rec["agent_transcript"]["status"] == "none"
    assert not (tmp_path / "out" / "agent-transcript.json").exists()


# ------------------------------------------------------------------ signed run records

def test_hold_run_record_is_signed_and_verifies_from_disk(tmp_path, aegis_home):
    _, rec, it = _hold_run(tmp_path)
    assert it["verdict"].startswith("HOLD")
    disk = json.loads((tmp_path / "out" / "remediation-run.json").read_text())
    assert disk == rec and disk["signature"]["status"] == "SIGNED"
    assert disk["signature"]["signed_message"] == runrecord.RUN_LABEL
    ok, msg = runrecord.verify(disk, [aegis_home["bundle"]])
    assert ok, msg
    assert not runrecord.verify(disk, ["00" * 32])[0]  # signer not pinned
    disk["items"][0]["verdict"] = "SHIP"
    ok, msg = runrecord.verify(disk, [aegis_home["bundle"]])
    assert not ok and "verification failed" in msg


def test_run_record_and_bundle_signatures_never_cross_verify(tmp_path, aegis_home):
    from aegis.signing import verify_bundle
    w = ta._work_item()
    _, rec, it = _run(tmp_path, AgentLoopPort(RecordedAgentAdapter(ta._ship_turns(w.id), model="m")))
    assert it["verdict"] == "SHIP"
    trust = [aegis_home["bundle"]]
    assert not verify_bundle(rec, trust)[0]
    bundle = dict(it["bundle"])
    assert verify_bundle(bundle, trust)[0]
    assert not runrecord.verify(bundle, trust)[0]
    bundle["kind"] = runrecord.KIND  # relabelled bundle: wrong domain, and the label says so
    assert not runrecord.verify(bundle, trust)[0]
    bundle["signature"] = dict(bundle["signature"], signed_message=runrecord.RUN_LABEL)
    assert not runrecord.verify(bundle, trust)[0]


def test_run_without_a_key_is_recorded_unsigned_and_verdicts_stand(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_HOME", str(tmp_path / "no-key-here"))
    monkeypatch.delenv("AEGIS_SIGNER", raising=False)
    _, rec, it = _hold_run(tmp_path)
    assert rec["signature"]["status"].startswith("UNSIGNED - ")
    assert str(tmp_path) not in json.dumps(rec["signature"])
    assert it["verdict"].startswith("HOLD - wire contract")
    assert not runrecord.verify(rec, ["00" * 32])[0]


def test_verify_run_cli(tmp_path, aegis_home, capsys):
    _hold_run(tmp_path)
    path = str(tmp_path / "out" / "remediation-run.json")
    assert main(["verify-run", path, "--trust", aegis_home["bundle"]]) == 0
    assert "VALID" in capsys.readouterr().out
    assert main(["verify-run", path, "--trust", "00" * 32]) == 1
    assert main(["verify-run"]) == 2


# ------------------------------------------------------------------ escalation

def test_every_hold_is_written_to_escalations_with_its_kind_and_record_hash(tmp_path):
    o, rec, it = _hold_run(tmp_path)
    lines = (tmp_path / "out" / escalation.FILE).read_text().splitlines()
    (e,) = [json.loads(x) for x in lines]
    assert e["work_item"] == it["id"] and e["verdict"] == it["verdict"]
    assert e["hold_kind"] == explain_hold(it["verdict"])["kind"] != "other"
    assert e["run_record_sha3"] == runrecord.record_sha3(rec)
    assert o.last_escalation["count"] == 1 and "forge" not in o.last_escalation  # forge is opt-in


def test_ship_and_not_requested_are_never_escalated(tmp_path):
    rec = {"kind": "remediation-run", "items": [{"id": "a", "verdict": "SHIP"},
                                                {"id": "b", "verdict": "NOT REQUESTED"},
                                                {"id": "c", "verdict": "HOLD - budget: 4 attempts"}]}
    got = escalation.entries(rec, "repo")
    assert [e["work_item"] for e in got] == ["c"] and got[0]["hold_kind"] == "budget"
    assert escalation.write(str(tmp_path / "missing-dir"), got) == "FileNotFoundError"


def test_forge_issue_opened_once_per_item_and_kind(tmp_path):
    forge = FakeForge(str(tmp_path / "forge"))
    for n in ("one", "two"):
        o = _orch(RecordedPort([ta.side_channel_patch(ta._work_item().id)], model="recorded"))
        o.escalation_forge, o.escalation_repo = forge, "acme/app"
        o.run(ta.BEFORE, str(tmp_path / n))
        status = o.last_escalation["forge"][0]["status"]
        assert status == ("opened" if n == "one" else "exists")
    (issue,) = forge._issues()
    assert issue["repo"] == "acme/app" and o.last_escalation["entries"][0]["dedupe_key"] in issue["title"]


def test_forge_outage_never_touches_the_run(tmp_path):
    class Down:
        def find_issue(self, repo, key):
            raise ConnectionError("down")

    o = _orch(RecordedPort([ta.side_channel_patch(ta._work_item().id)], model="recorded"))
    o.escalation_forge, o.escalation_repo = Down(), "acme/app"
    rec = o.run(ta.BEFORE, str(tmp_path / "out"))
    assert rec["items"][0]["verdict"].startswith("HOLD - wire contract")
    assert o.last_escalation["forge"] == [{"dedupe_key": o.last_escalation["entries"][0]["dedupe_key"],
                                           "status": "failed", "error": "ConnectionError"}]


def test_escalations_file_is_per_run_like_the_run_record(tmp_path):
    _hold_run(tmp_path)
    _hold_run(tmp_path)  # same --out
    lines = (tmp_path / "out" / escalation.FILE).read_text().splitlines()
    rec = json.loads((tmp_path / "out" / "remediation-run.json").read_text())
    assert len(lines) == 1 and json.loads(lines[0])["run_record_sha3"] == runrecord.record_sha3(rec)
    escalation.write(str(tmp_path / "out"), [])  # a later run with no HOLD leaves no stale file
    assert not (tmp_path / "out" / escalation.FILE).exists()


def test_cli_live_transcript_replays_into_a_separate_out(tmp_path):
    """The runbook workflow: the saved transcript of one CLI run replays through the CLI (rule-first on, as by
    default) into another --out with the same verdicts and patched tree."""
    import test_cli_agent_loop as tc
    first = tmp_path / "t.json"
    first.write_text(json.dumps({"model": "live", "turns": tc._turns()}))
    common = ["--sandbox", "none", "--allow-unsandboxed", "--rollout", "cutover"]
    assert main(["remediate", tc.BEFORE, "--out", str(tmp_path / "o1"), "--agent-transcript", str(first), *common]) == 0
    saved = tmp_path / "o1" / "agent-transcript.json"
    assert main(["remediate", tc.BEFORE, "--out", str(tmp_path / "o2"), "--agent-transcript", str(saved), *common]) == 0
    r1, r2 = (json.loads((tmp_path / d / "remediation-run.json").read_text()) for d in ("o1", "o2"))
    assert [i["verdict"] for i in r1["items"]] == [i["verdict"] for i in r2["items"]] == ["SHIP"]
    assert (r1["items"][0]["bundle"]["subject"]["head"]["tree_sha3"]
            == r2["items"][0]["bundle"]["subject"]["head"]["tree_sha3"])
    assert saved.read_bytes() == (tmp_path / "o2" / "agent-transcript.json").read_bytes()
