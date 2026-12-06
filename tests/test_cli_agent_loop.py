"""CLI wiring for the agent loop: --agent-transcript replay, flag errors, qualify rows."""
import json
import os

import pytest

pytest.importorskip("jsonschema")

import test_remediate as tr

from aegis import cli
from aegis.inference.adapters.recorded_agent import RecordedAgentAdapter
from aegis.qualify import qualify
from aegis.remediate.agent_loop import AgentLoopPort
from aegis.sandbox import SandboxRunner
from aegis.remediate.orchestrator import Budgets

BEFORE = os.path.join(tr.FIX, "wrapper", "before")


def _turns():
    w, p = tr.good_script("wrapper")
    t = tr.make_test_proposal(w.id, tr.WRAPPER_STRONG)
    sub = lambda n, a: {"tool_calls": [{"name": n, "arguments": a}], "stop": "tool_use", "usage": {"input_tokens": 5}}
    return [sub("submit_patch", p), sub("submit_tests", t), sub("submit_description", dict(tr.PR_DESC))]


def test_cli_agent_transcript_ships(tmp_path):
    tp = tmp_path / "t.json"
    tp.write_text(json.dumps({"model": "recorded-agent", "turns": _turns()}))
    out = tmp_path / "out"
    rc = cli.main(["remediate", BEFORE, "--out", str(out), "--agent-transcript", str(tp), "--sandbox", "none",
                   "--allow-unsandboxed", "--rollout", "cutover"])
    assert rc == 0
    rec = json.loads((out / "remediation-run.json").read_text())
    (it,) = rec["items"]
    assert it["verdict"] == "SHIP" and it["agent"]["turns"] >= 3
    assert {i["op"] for i in it["inference"]} == {"agent_turn"}


def test_cli_preset_provider_needs_model(tmp_path, capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(["remediate", BEFORE, "--out", str(tmp_path / "o"), "--provider", "gemini"])
    assert e.value.code == 2
    assert "--model" in capsys.readouterr().err


def test_cli_agent_loop_with_answers_exits_2(tmp_path, capsys):
    (tmp_path / "book").mkdir()
    rc = cli.main(["remediate", BEFORE, "--out", str(tmp_path / "o"), "--agent-loop", "--answers", str(tmp_path / "book")])
    assert rc == 2
    assert "--answers replays single-shot runs; use --agent-transcript for agent-loop replay" in capsys.readouterr().out


def test_cli_bad_base_url_exits_2(tmp_path, capsys):
    with pytest.raises(SystemExit) as e:
        cli.main(["remediate", BEFORE, "--out", str(tmp_path / "o"), "--provider", "ollama", "--model", "m",
                  "--base-url", "http://example.com/v1"])
    assert e.value.code == 2


def test_make_port_preset_and_budgets():
    import argparse
    ap = argparse.ArgumentParser(); cli._provider_args(ap)
    a = ap.parse_args(["--provider", "ollama", "--model", "m", "--agent-loop", "--max-turns", "3", "--token-ceiling", "99",
                       "--tool-mode", "json"])
    port = cli._make_port(a)
    assert isinstance(port, AgentLoopPort) and port.tool_mode == "json"
    assert port.budgets.max_turns == 3 and port.budgets.max_tool_calls == 8 and port.budgets.token_ceiling == 99
    a = ap.parse_args(["--provider", "ollama", "--model", "m"])
    from aegis.inference.adapters import OpenAICompatPort
    p = cli._make_port(a)
    assert type(p) is OpenAICompatPort and p.base_url == "http://localhost:11434/v1"


def test_qualify_rows_carry_turns(tmp_path):
    adapter = lambda: AgentLoopPort(RecordedAgentAdapter(_turns(), model="recorded-agent"))
    rep = qualify(lambda _n: adapter(), [("wrapper", BEFORE)], str(tmp_path), SandboxRunner(backend="none"),
                  Budgets(patch_attempts=2, test_attempts=2), allow_unsandboxed=True, rollout="cutover")
    (row,) = [r for r in rep["rows"] if r["item"]]
    assert row["turns"] >= 3 and row["tool_calls"] >= 0 and row["retries"] == 0
    from aegis.qualify import summary
    assert "turns" in summary(rep)
