"""The HOLD action table inside a run (next steps fed back, one switch to JSON tool mode) and the zero-token
preflight (`Orchestrator.preflight`, `aegis preflight`, MCP `aegis_preflight`)."""
import dataclasses
import json
import os
import shutil

import pytest

import test_agent_loop_orchestrator as lo
from aegis import cli
from aegis.inference.adapters.recorded_agent import RecordedAgentAdapter
from aegis.remediate.agent_loop import AgentLoopPort
from aegis.remediate.orchestrator import Orchestrator, with_next_step
from aegis.sandbox import SandboxRunner


class ScriptedAdapter(RecordedAgentAdapter):
    """A recorded script that presents itself as a live provider, so the loop may change its tool mode."""
    def describe(self):
        return dataclasses.replace(super().describe(), provider="scripted")


def json_call(name, args):
    return {"text": json.dumps({"tool": name, "arguments": args}), "stop": "complete", "usage": {"input_tokens": 5}}


BROKEN = {"text": "", "stop": "error", "usage": {"input_tokens": 5}}


# -- next steps fed back on retry
def test_with_next_step_only_for_retry_rows():
    v = "HOLD - wire contract: billing/receipts.py:12 side channel"
    assert with_next_step(v).startswith(v + "\nNext step: Carry the hybrid signature in the existing field")
    assert with_next_step("HOLD - context too large: 9 files") == "HOLD - context too large: 9 files"  # change row
    assert with_next_step("HOLD - something new") == "HOLD - something new"  # unknown: stop, nothing for the model


def test_late_check_feedback_carries_next_step(tmp_path, aegis_home, monkeypatch):
    w = lo._work_item()
    seen = []
    real = AgentLoopPort.propose_patch

    def spy(self, req):
        seen.append(req.feedback)
        return real(self, req)
    monkeypatch.setattr(AgentLoopPort, "propose_patch", spy)
    turns = [lo.submit("submit_patch", lo.side_channel_patch(w.id)), lo.submit("submit_patch", lo.good_patch(w.id)),
             lo.submit("submit_tests", lo.strong_tests(w.id)), lo.submit("submit_description", dict(lo.tr.PR_DESC))]
    rec, it = lo.orchestrate(tmp_path, AgentLoopPort(RecordedAgentAdapter(turns, model="recorded-agent")))
    assert it["verdict"] == "SHIP", it["transitions"]
    assert seen[0] == "" and seen[1].startswith("HOLD - wire contract")
    assert "\nNext step: Carry the hybrid signature in the existing field" in seen[1]


# -- one switch to JSON tool mode
def test_fall_back_to_json_once_and_never_on_replay():
    live = AgentLoopPort(ScriptedAdapter([BROKEN], model="m"))
    live._convs[("wi-1", "patch")] = object(); live._convs[("wi-2", "patch")] = object()
    assert live.fall_back_to_json("wi-1") is True and live.tool_mode == "json"
    assert ("wi-1", "patch") not in live._convs and ("wi-2", "patch") in live._convs
    assert live.fall_back_to_json("wi-1") is False  # once
    assert live.summary("wi-1")["tool_mode"] == {"started": "native", "ended": "json"}
    assert "tool_mode" not in live.summary("wi-2")  # a later item starts in JSON mode: no switch of its own
    replay = AgentLoopPort(RecordedAgentAdapter([BROKEN], model="m"))
    assert replay.fall_back_to_json("wi-1") is False and replay.tool_mode == "native"
    assert "tool_mode" not in replay.summary("wi-1")
    assert AgentLoopPort(ScriptedAdapter([BROKEN], model="m"), tool_mode="json").fall_back_to_json("x") is False


def test_broken_tool_call_switches_to_json_then_ships(tmp_path, aegis_home):
    w = lo._work_item()
    turns = [BROKEN, json_call("submit_patch", lo.good_patch(w.id)), json_call("submit_tests", lo.strong_tests(w.id)),
             json_call("submit_description", dict(lo.tr.PR_DESC))]
    rec, it = lo.orchestrate(tmp_path, AgentLoopPort(ScriptedAdapter(turns, model="scripted-agent")))
    assert it["verdict"] == "SHIP", it["transitions"]
    notes = [t["note"] for t in it["transitions"] if t["state"] == "RETRY"]
    assert notes == ["switched to JSON tool mode after: invalid_output: unexpected stop error"]
    assert it["agent"]["tool_mode"] == {"started": "native", "ended": "json"}
    assert it["attempts"] == 2  # the switch used one patch attempt
    assert rec["signature"]["status"] != "UNSIGNED"  # the switch is in the signed record


def test_broken_tool_call_on_last_attempt_holds(tmp_path):
    w = lo._work_item()
    rec, it = lo.orchestrate(tmp_path, AgentLoopPort(ScriptedAdapter([BROKEN], model="scripted-agent")), attempts=1)
    assert it["verdict"] == "HOLD - invalid_output: unexpected stop error"
    assert not [t for t in it["transitions"] if t["state"] == "RETRY"]


def test_replayed_broken_tool_call_holds(tmp_path):
    rec, it = lo.orchestrate(tmp_path, AgentLoopPort(RecordedAgentAdapter([BROKEN], model="recorded-agent")))
    assert it["verdict"] == "HOLD - invalid_output: unexpected stop error"


def test_only_the_no_tool_calling_unsupported_switches():
    class Port:
        def __init__(self): self.calls = 0
        def fall_back_to_json(self, wid): self.calls += 1; return True
    from aegis.remediate.orchestrator import ItemRun
    o = Orchestrator(Port(), SandboxRunner(backend="none"), allow_unsandboxed=True)
    it = ItemRun("wi-1", "p", "Python", ".", [])
    assert o._switch_tool_mode(it, "HOLD - unsupported: X has no tool calling; use --tool-mode json") is True
    assert o._switch_tool_mode(it, "HOLD - unsupported: something else") is False
    assert o._switch_tool_mode(it, "HOLD - refusal: no") is False
    assert o.port.calls == 1


# -- preflight
def _preflight(tmp_path, repo=lo.BEFORE, **kw):
    o = Orchestrator(None, SandboxRunner(backend="none"), allow_unsandboxed=True,
                     scope=lo.scopes.load(lo.scopes.QUALIFICATION_SCOPE), rollout="staged", **kw)
    return o.preflight(repo, str(tmp_path / "pre"))


def test_preflight_ready_without_a_port(tmp_path, aegis_home):
    rep = _preflight(tmp_path)
    (row,) = rep["items"]
    assert rep["kind"] == "preflight" and "signature" not in rep
    assert row["verdict"] == "READY" and rep["ready"] == [row["id"]]
    assert rep["signer"] == {"ready": True} and rep["baseline_tests_pass"] is True
    on_disk = json.loads((tmp_path / "pre" / "preflight.json").read_text())
    assert on_disk == rep
    assert not (tmp_path / "pre" / "tree").exists() and not (tmp_path / "pre" / "remediation-run.json").exists()


def test_preflight_baseline_failure_carries_action(tmp_path, aegis_home):
    repo = tmp_path / "repo"
    shutil.copytree(lo.BEFORE, repo)
    tests = [os.path.join(d, f) for d, _, fs in os.walk(repo) for f in fs if f.startswith("test_") and f.endswith(".py")]
    with open(tests[0], "a") as fh:
        fh.write("\n\ndef test_already_broken():\n    assert False\n")
    rep = _preflight(tmp_path, repo=str(repo))
    (row,) = rep["items"]
    assert rep["ready"] == [] and rep["baseline_tests_pass"] is False
    assert row["verdict"].startswith("HOLD - ") and row["action"] in ("retry", "change", "stop")
    assert row["hold_kind"] and row["next_step"]


def test_preflight_without_signer(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_HOME", str(tmp_path / "empty-home"))
    rep = _preflight(tmp_path)
    (row,) = rep["items"]
    assert rep["signer"]["ready"] is False
    assert row["verdict"].startswith("HOLD - signer unavailable") and row["hold_kind"] == "signing"


def test_preflight_cli(tmp_path, aegis_home, capsys):
    rc = cli.main(["preflight", lo.BEFORE, "--out", str(tmp_path / "o"), "--sandbox", "none", "--allow-unsandboxed",
                   "--scope", lo.scopes.QUALIFICATION_SCOPE, "--rollout", "staged"])
    out = capsys.readouterr().out
    assert rc == 0, out
    assert "READY" in out and "no model was called" in out


# -- MCP aegis_preflight
@pytest.fixture
def mcp_ws(tmp_path, monkeypatch, aegis_home):
    import test_mcp as tm
    root = tmp_path / "ws"
    shutil.copytree(os.path.join(tm.FIX, "token", "before"), root / "svc")
    monkeypatch.setenv("AEGIS_HOME", os.environ["AEGIS_HOME"])
    return root


def test_mcp_preflight_uses_no_attempt(mcp_ws):
    import test_mcp as tm
    from aegis.mcp_server import AegisTools, Budget
    tools = AegisTools(str(mcp_ws), sandbox="none", allow_unsandboxed=True)
    r = tm.call(tools, "aegis_preflight", {"path": "svc"})
    assert r["kind"] == "preflight" and r["report"].endswith("preflight.json")
    assert r["items"]
    for it in r["items"]:
        assert it["verdict"] == "READY" or {"hold_kind", "action", "next_step"} <= set(it), it
    assert all(Budget(4).used(str(mcp_ws / "svc"), it["id"]) == 0 for it in r["items"])


def test_mcp_preflight_dirty_tree_holds_ready_items(mcp_ws):
    import subprocess
    import test_mcp as tm
    from aegis.mcp_server import AegisTools
    svc = mcp_ws / "svc"
    git = ["git", "-C", str(svc), "-c", "user.name=t", "-c", "user.email=t@example.invalid"]
    subprocess.run(git + ["init", "-q"], check=True)
    subprocess.run(git + ["add", "-A"], check=True)
    subprocess.run(git + ["commit", "-qm", "base"], check=True)
    (svc / "untracked.txt").write_text("x")
    r = tm.call(AegisTools(str(mcp_ws), sandbox="none", allow_unsandboxed=True), "aegis_preflight", {"path": "svc"})
    assert r["ready"] == []
    assert any(it["verdict"].startswith("HOLD - uncommitted changes") and it["hold_kind"] == "workspace"
               for it in r["items"]), r["items"]
