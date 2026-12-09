"""Any model, hosted or local, over either wire protocol: named endpoints, openai-compat and anthropic-compat."""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

import pytest

from aegis import cli
from aegis.inference.adapters.openai_compat import PROVIDER_PRESETS, OpenAICompatPort, _endpoint_ok

LOCAL = {"ollama", "lmstudio", "vllm", "llamacpp"}


def _args(*argv):
    import argparse
    ap = argparse.ArgumentParser()
    cli._provider_args(ap)
    return ap.parse_args(list(argv))


def test_every_named_endpoint_is_https_or_localhost_and_has_its_own_key_variable():
    keys = set()
    for name, p in PROVIDER_PRESETS.items():
        u = urlsplit(p["base_url"])
        assert _endpoint_ok(p["base_url"]), name
        assert (u.scheme == "http" and u.hostname == "localhost") if name in LOCAL else u.scheme == "https", name
        assert p["api_key_env"].endswith("_API_KEY"), name
        keys.add(p["api_key_env"])
    assert len(keys) == len(PROVIDER_PRESETS)  # a key meant for one endpoint is never read for another
    assert not {"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN"} & keys


def test_every_named_endpoint_and_both_protocols_are_cli_choices():
    choices = set(cli._provider_choices())
    assert {"anthropic-compat", "openai-compat", *PROVIDER_PRESETS} <= choices


def test_named_endpoint_uses_its_url_and_key_variable(monkeypatch):
    monkeypatch.setenv("GROQ_API_KEY", "gk")
    port = cli._make_base_port(_args("--provider", "groq", "--model", "m"))
    assert isinstance(port, OpenAICompatPort)
    assert port.base_url == "https://api.groq.com/openai/v1" and port.api_key == "gk"


def test_api_key_env_overrides_which_variable_holds_the_key(monkeypatch):
    monkeypatch.setenv("MY_GATEWAY_KEY", "mine")
    monkeypatch.setenv("AEGIS_OPENAI_COMPAT_API_KEY", "default")
    port = cli._make_base_port(_args("--provider", "openai-compat", "--base-url", "https://llm.example/v1",
                                     "--model", "m", "--api-key-env", "MY_GATEWAY_KEY"))
    assert port.api_key == "mine"


def test_openai_compat_rejects_a_plain_http_remote_endpoint():
    with pytest.raises(SystemExit):
        cli._make_base_port(_args("--provider", "openai-compat", "--base-url", "http://llm.example/v1", "--model", "m"))


@pytest.mark.parametrize("argv", [
    ("--provider", "anthropic-compat", "--model", "m"),
    ("--provider", "anthropic-compat", "--base-url", "http://localhost:8080"),
    ("--provider", "anthropic-compat", "--base-url", "http://llm.example", "--model", "m"),
    ("--provider", "anthropic-compat", "--base-url", "http://localhost.evil.example", "--model", "m"),
    ("--provider", "bedrock", "--base-url", "https://gw.example"),
    ("--provider", "anthropic", "--api-key-env", "X"),
])
def test_bad_endpoint_options_are_refused(argv):
    pytest.importorskip("anthropic")
    with pytest.raises(SystemExit):
        cli._make_base_port(_args(*argv))


def test_anthropic_base_url_points_the_claude_client_at_a_gateway(monkeypatch):
    pytest.importorskip("anthropic")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    port = cli._make_base_port(_args("--provider", "anthropic", "--base-url", "https://gw.example/anthropic"))
    assert str(port.client.base_url).rstrip("/") == "https://gw.example/anthropic"
    assert port.describe().provider == "anthropic" and port.fallbacks


class _Messages(BaseHTTPRequestHandler):
    """A minimal Anthropic Messages endpoint: one tool call, then text."""
    seen: list = []

    def do_POST(self):  # noqa: N802
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        type(self).seen.append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()},
                                "body": body})
        if len(type(self).seen) == 1:
            content = [{"type": "text", "text": "looking"},
                       {"type": "tool_use", "id": "tu_1", "name": "read_file_range", "input": {"path": "a.py"}}]
            stop = "tool_use"
        else:
            content, stop = [{"type": "text", "text": "done"}], "end_turn"
        out = json.dumps({"id": "msg_1", "type": "message", "role": "assistant", "model": "local-model",
                          "content": content, "stop_reason": stop, "stop_sequence": None,
                          "usage": {"input_tokens": 11, "output_tokens": 7}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *a):
        pass


@pytest.fixture
def messages_server():
    _Messages.seen = []
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Messages)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    yield f"http://127.0.0.1:{srv.server_address[1]}", _Messages.seen
    srv.shutdown()


@pytest.mark.parametrize("compat_key", ["compat-key", None])
def test_anthropic_compat_speaks_messages_and_never_sends_anthropic_credentials(messages_server, monkeypatch,
                                                                                compat_key):
    pytest.importorskip("anthropic")
    from aegis.inference.adapters.anthropic_adapter import NO_KEY
    from aegis.inference.port import ToolSpec
    url, seen = messages_server
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-real-secret")
    monkeypatch.setenv("ANTHROPIC_AUTH_TOKEN", "real-oauth-token")
    if compat_key:
        monkeypatch.setenv("AEGIS_ANTHROPIC_COMPAT_API_KEY", compat_key)
    else:
        monkeypatch.delenv("AEGIS_ANTHROPIC_COMPAT_API_KEY", raising=False)
    port = cli._make_base_port(_args("--provider", "anthropic-compat", "--base-url", url, "--model", "local-model"))
    assert port.describe().provider == "anthropic-compatible" and port.endpoint_host() == url

    tools = [ToolSpec(name="read_file_range", description="read", parameters={"type": "object", "properties": {}})]
    t1 = port.converse("sys", [{"role": "user", "content": "go"}], tools, "high")
    assert t1.stop == "tool_use" and t1.tool_calls[0].name == "read_file_range"
    assert t1.tool_calls[0].arguments == {"path": "a.py"} and t1.model_answered == "local-model"
    msgs = [{"role": "user", "content": "go"},
            {"role": "assistant", "content": "looking", "tool_calls": [
                {"id": "tu_1", "name": "read_file_range", "arguments": {"path": "a.py"}}]},
            {"role": "tool", "tool_call_id": "tu_1", "content": "print(1)"}]
    t2 = port.converse("sys", msgs, tools, "high")
    assert t2.stop == "complete" and t2.text == "done"

    assert [s["path"] for s in seen] == ["/v1/messages", "/v1/messages"]
    for s in seen:
        h, b = s["headers"], s["body"]
        sent = h.get("x-api-key") or h.get("authorization", "").removeprefix("Bearer ")  # SDK versions differ
        assert sent == (compat_key or NO_KEY)
        assert "sk-ant-real-secret" not in json.dumps(s) and "real-oauth-token" not in json.dumps(s)
        assert "output_config" not in b and "fallbacks" not in b  # Claude-only fields are not sent
        assert b["model"] == "local-model" and b["system"] == "sys"
    assert seen[1]["body"]["messages"][2]["content"][0]["type"] == "tool_result"


def test_anthropic_compat_with_json_tool_mode_goes_through_the_agent_loop_port(messages_server, monkeypatch):
    pytest.importorskip("anthropic")
    from aegis.remediate.agent_loop import AgentLoopPort
    url, _ = messages_server
    a = _args("--provider", "anthropic-compat", "--base-url", url, "--model", "m", "--agent-loop",
              "--tool-mode", "json")
    port = cli._make_port(a)
    assert isinstance(port, AgentLoopPort) and port.describe().provider == "anthropic-compatible"
