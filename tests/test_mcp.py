"""`aegis mcp`: the MCP server exposes Aegis to an external coding agent without weakening verification."""
import json
import os
import shutil
import subprocess
import sys

import pytest

pytest.importorskip("mcp.server.mcpserver")
pytest.importorskip("jsonschema")
import anyio  # noqa: E402
from mcp.client.client import Client  # noqa: E402

from aegis.mcp_server import AegisTools, Budget, build_server  # noqa: E402
from test_remediate import FIX, make_diff  # noqa: E402

TOOLS = {"aegis_scan", "aegis_plan", "aegis_context", "aegis_qualify_patch", "aegis_verify", "aegis_explain_hold"}
# Argument names that would let an agent weaken the pipeline. None may exist on any tool.
FORBIDDEN = ("skip", "network", "scope", "override", "equivalent", "unsandboxed", "sandbox", "image", "budget",
             "attempts", "trust_any", "no_verify", "gate", "mutant")


@pytest.fixture
def ws(tmp_path, monkeypatch, aegis_home):
    root = tmp_path / "ws"
    shutil.copytree(os.path.join(FIX, "token", "before"), root / "svc")
    monkeypatch.setenv("AEGIS_HOME", os.environ["AEGIS_HOME"])
    Budget(4).reset()
    return root


def call(tools, name, args):
    async def go():
        async with Client(build_server(tools)) as c:
            r = await c.call_tool(name, args)
            text = r.content[0].text if r.content else "{}"
            return json.loads(text)
    return anyio.run(go)


def list_tools(tools):
    async def go():
        async with Client(build_server(tools)) as c:
            return (await c.list_tools()).tools
    return anyio.run(go)


def test_tools_and_no_weakening_arguments(ws):
    tools = list_tools(AegisTools(str(ws), sandbox="none", allow_unsandboxed=True))
    assert {t.name for t in tools} == TOOLS
    for t in tools:
        schema = getattr(t, "inputSchema", None) or getattr(t, "input_schema", {})
        for arg in schema.get("properties", {}):
            assert not any(f in arg.lower() for f in FORBIDDEN), (t.name, arg)


@pytest.mark.parametrize("path", ["..", "../..", "/etc", "svc/../../x", "svc/\x00"])
def test_paths_must_stay_inside_the_workspace(ws, path):
    out = call(AegisTools(str(ws), sandbox="none", allow_unsandboxed=True), "aegis_scan", {"path": path})
    assert "error" in out and ("outside the workspace" in out["error"] or "invalid path" in out["error"])


def test_symlink_escape_is_rejected(ws, tmp_path):
    (tmp_path / "outside").mkdir()
    os.symlink(tmp_path / "outside", ws / "link")
    out = call(AegisTools(str(ws), sandbox="none", allow_unsandboxed=True), "aegis_scan", {"path": "link"})
    assert "outside the workspace" in out["error"]


def _item(tools):
    plan = call(tools, "aegis_plan", {"path": "svc"})
    (wi,) = [w for w in plan["work_items"] if w["eligible"]]
    return wi["work_item"]


def test_end_to_end_ship_signed_and_verifiable(ws, aegis_home):
    tools = AegisTools(str(ws), sandbox="none", allow_unsandboxed=True)
    scan = call(tools, "aegis_scan", {"path": "svc"})
    assert scan["confirmed"] >= 1 and scan["sarif"].startswith(".aegis/mcp/")
    wi = _item(tools)
    ctx = call(tools, "aegis_context", {"path": "svc", "work_item": wi})
    assert ctx["files"] and ctx["patch_schema"]["required"] and ctx["attempts_used"] == 0
    # What a correct agent submits: the fixture's reference patch and reference tests (as in the qualification replay).
    exp = json.loads(open(os.path.join(FIX, "token", "expected.json")).read())
    diff, _ = make_diff(os.path.join(FIX, "token", "before"), os.path.join(FIX, "token", exp.get("reference", "after")))
    tests = open(os.path.join(FIX, "token", "reference_tests.py")).read()
    res = call(tools, "aegis_qualify_patch", {
        "path": "svc", "work_item": wi, "diff": diff, "rationale": "hybrid Ed25519 + ML-DSA-65",
        "test_files": [{"path": exp.get("reference_tests_path", "tests/test_pqc_reference.py"), "content": tests}],
        "new_dependencies": [{"ecosystem": "pypi", "name": "pqcrypto", "version": "1.0.0"}],
        "key_material_changes": [{"kind": "new-keypair", "algorithm": "ML-DSA-65", "persisted_via": "constructor"}],
        "agent": "test-agent/1.0"})
    assert res["verdict"] == "SHIP", res
    assert res["mutation_gate"]["passed"] is True and res["attempt"] == 1 and not res["survivors"]
    v = call(tools, "aegis_verify", {"record": res["attestation"], "trusted": [aegis_home["bundle"]]})
    assert v["ok"] is True and v["verdict"] == "SHIP"
    rec = json.loads((ws / res["attestation"]).read_text())
    leaves = rec["inference"]
    assert leaves and all(x["provider"] == "mcp-agent" and x["model_requested"] == "test-agent/1.0" for x in leaves)
    bad = call(tools, "aegis_verify", {"record": res["attestation"], "trusted": ["00" * 32]})
    assert bad["ok"] is False
    assert call(tools, "aegis_verify", {"record": res["attestation"], "trusted": []})["ok"] is False


def test_bad_patch_returns_feedback_and_budget_runs_out(ws):
    tools = AegisTools(str(ws), sandbox="none", allow_unsandboxed=True, max_attempts=2)
    wi = _item(tools)
    args = {"path": "svc", "work_item": wi, "rationale": "x", "test_files": [],
            "diff": "--- a/token_service.py\n+++ b/token_service.py\n@@ -1,1 +1,1 @@\n-not in the file\n+x\n"}
    r1 = call(tools, "aegis_qualify_patch", args)
    assert r1["verdict"].startswith("HOLD") and "awaiting_answer" in r1["verdict"] and r1["feedback"]
    r2 = call(tools, "aegis_qualify_patch", args)
    assert r2["attempt"] == 2
    r3 = call(tools, "aegis_qualify_patch", args)
    assert r3["verdict"] == "HOLD - budget"


def test_unknown_work_item_is_an_error(ws):
    out = call(AegisTools(str(ws), sandbox="none", allow_unsandboxed=True), "aegis_context",
               {"path": "svc", "work_item": "wi-nope"})
    assert "unknown work item" in out["error"]


def test_stdio_server_keeps_stdout_clean(ws, aegis_home):
    """The real stdio entrypoint: the first stdout bytes are a JSON-RPC response, nothing else."""
    env = {**os.environ, "PYTHONPATH": os.path.join(os.path.dirname(__file__), "..")}
    p = subprocess.Popen([sys.executable, "-m", "aegis", "mcp", "--workspace", str(ws)], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
    init = {"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "pytest", "version": "0"}}}
    try:
        p.stdin.write((json.dumps(init) + "\n").encode()); p.stdin.flush()
        line = p.stdout.readline()
        msg = json.loads(line)
        assert msg["id"] == 1 and "result" in msg and msg["result"]["serverInfo"]["name"] == "aegis-pqc"
    finally:
        p.kill(); p.wait(timeout=10)


def test_unsandboxed_needs_operator_opt_in(ws):
    from aegis.mcp_server import main
    assert main(["--workspace", str(ws), "--sandbox", "none"]) == 2
