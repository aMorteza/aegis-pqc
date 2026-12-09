import json

import pytest

from aegis.inference.adapters.openai_compat import PROVIDER_PRESETS, OpenAICompatPort
from aegis.inference.port import ToolSpec

TOOLS = [ToolSpec("read_file", "read", {"type": "object", "properties": {"path": {"type": "string"}}})]


def make(resp):
    seen = {}

    def transport(url, headers, body, timeout):
        seen.update(url=url, headers=headers, body=body)
        return resp

    return OpenAICompatPort("https://x.test/v1", "m", transport=transport), seen


def reply(msg=None, finish="stop", usage=None, model="m-1"):
    r = {"model": model, "choices": [{"message": msg or {"content": "hi"}, "finish_reason": finish}]}
    if usage is not None:
        r["usage"] = usage
    return r


def test_request_shape_and_message_mapping():
    p, seen = make(reply())
    msgs = [
        {"role": "user", "content": "go"},
        {"role": "assistant", "content": "", "tool_calls": [{"id": "c1", "name": "read_file", "arguments": {"path": "a"}}]},
        {"role": "tool", "tool_call_id": "c1", "name": "read_file", "content": "data"},
    ]
    p.converse("sys", msgs, TOOLS, "high")
    b = seen["body"]
    assert seen["url"] == "https://x.test/v1/chat/completions"
    assert b["messages"][0] == {"role": "system", "content": "sys"}
    assert b["messages"][1] == {"role": "user", "content": "go"}
    a = b["messages"][2]
    assert a["role"] == "assistant"
    assert a["tool_calls"] == [{"id": "c1", "type": "function",
                                "function": {"name": "read_file", "arguments": json.dumps({"path": "a"})}}]
    assert b["messages"][3] == {"role": "tool", "tool_call_id": "c1", "content": "data"}
    assert b["tools"] == [{"type": "function", "function": {
        "name": "read_file", "description": "read", "parameters": TOOLS[0].parameters}}]
    assert "response_format" not in b
    assert b["model"] == "m"


def test_assistant_without_calls_has_no_tool_calls_key_and_no_tools_when_none():
    p, seen = make(reply())
    p.converse("s", [{"role": "assistant", "content": "x", "tool_calls": []}], None, "low")
    assert "tool_calls" not in seen["body"]["messages"][1]
    assert "tools" not in seen["body"]


def test_tool_calls_parsed():
    msg = {"content": None, "tool_calls": [{"id": "c1", "type": "function",
           "function": {"name": "read_file", "arguments": '{"path": "a.py"}'}}]}
    p, _ = make(reply(msg, "tool_calls"))
    t = p.converse("s", [], TOOLS, "low")
    assert t.stop == "tool_use" and t.model_answered == "m-1" and t.text == ""
    assert t.tool_calls[0].id == "c1" and t.tool_calls[0].arguments == {"path": "a.py"}


def test_invalid_json_arguments_marker():
    for args in ("{not json" + "x" * 300, "[1,2]"):
        msg = {"tool_calls": [{"id": "c", "function": {"name": "read_file", "arguments": args}}]}
        p, _ = make(reply(msg, "tool_calls"))
        t = p.converse("s", [], TOOLS, "low")
        assert t.tool_calls[0].arguments == {"__invalid_json__": args[:200]}


def test_empty_or_missing_tool_calls_parse():
    for msg in ({"content": "x", "tool_calls": []}, {"content": "x"}):
        p, _ = make(reply(msg, "tool_calls"))
        t = p.converse("s", [], TOOLS, "low")
        assert t.stop == "tool_use" and t.tool_calls == ()


def test_stops():
    assert make(reply(finish="stop"))[0].converse("s", [], None, "l").stop == "complete"
    assert make(reply(finish="length"))[0].converse("s", [], None, "l").stop == "max_tokens"
    assert make(reply(finish="content_filter"))[0].converse("s", [], None, "l").stop == "other"
    t = make(reply({"content": None, "refusal": "no"}, "stop"))[0].converse("s", [], None, "l")
    assert t.stop == "refusal"
    t = make(reply({"refusal": "no", "tool_calls": []}, "tool_calls"))[0].converse("s", [], None, "l")
    assert t.stop == "refusal" and t.tool_calls == ()


def test_usage_normalized_ints_only():
    u = {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15}
    assert make(reply(usage=u))[0].converse("s", [], None, "l").usage == {"input_tokens": 10, "output_tokens": 5}
    u = {"prompt_tokens": 10.5, "completion_tokens": "5"}
    assert make(reply(usage=u))[0].converse("s", [], None, "l").usage == {}
    u = {"prompt_tokens": True, "completion_tokens": 3}
    assert make(reply(usage=u))[0].converse("s", [], None, "l").usage == {"output_tokens": 3}
    assert make(reply())[0].converse("s", [], None, "l").usage == {}


def test_presets(monkeypatch):
    original = {
        "openai": {"base_url": "https://api.openai.com/v1", "api_key_env": "OPENAI_API_KEY"},
        "gemini": {"base_url": "https://generativelanguage.googleapis.com/v1beta/openai",
                   "api_key_env": "GEMINI_API_KEY"},
        "ollama": {"base_url": "http://localhost:11434/v1", "api_key_env": "OLLAMA_API_KEY"}}
    assert {k: PROVIDER_PRESETS[k] for k in original} == original  # later presets: tests/test_model_endpoints.py
    monkeypatch.setenv("GEMINI_API_KEY", "k")
    p = OpenAICompatPort(model="m", **PROVIDER_PRESETS["gemini"])
    assert p.api_key == "k"
    monkeypatch.delenv("OLLAMA_API_KEY", raising=False)
    o = OpenAICompatPort(model="m", **PROVIDER_PRESETS["ollama"])
    assert o.api_key == "" and o.supports_tools


def test_http_non_localhost_still_refused():
    with pytest.raises(ValueError):
        OpenAICompatPort("http://example.com/v1", "m")


def test_empty_or_missing_arguments_are_empty_dict():
    for fn in ({"name": "inspect_manifest", "arguments": ""}, {"name": "inspect_manifest", "arguments": "  \n"},
               {"name": "inspect_manifest"}, {"name": "inspect_manifest", "arguments": None}):
        p, _ = make(reply({"tool_calls": [{"id": "c", "function": fn}]}, "tool_calls"))
        assert p.converse("s", [], TOOLS, "l").tool_calls[0].arguments == {}


def test_stop_finish_with_tool_calls_is_tool_use():
    msg = {"tool_calls": [{"id": "c1", "function": {"name": "read_file", "arguments": '{"path": "a"}'}}]}
    t = make(reply(msg, "stop"))[0].converse("s", [], TOOLS, "l")
    assert t.stop == "tool_use" and t.tool_calls[0].arguments == {"path": "a"}
    t = make(reply(msg, "length"))[0].converse("s", [], TOOLS, "l")
    assert t.stop == "max_tokens" and t.tool_calls == ()


@pytest.mark.parametrize("url", ["http://localhost.evil.com/v1", "http://localhost@evil.com/v1",
                                 "http://127.0.0.1.evil.com/v1", "http://127.0.0.1@evil.com/v1",
                                 "http://user@localhost.evil.com/v1", "https:///v1", "ftp://localhost/v1", "http://example.com/v1",
                                 "http://localhost:notaport/v1"])
def test_base_url_rejects_lookalike_and_userinfo_hosts(url):
    """Ruling 9: the API key goes only to an https host, or to plain http on localhost itself."""
    with pytest.raises(ValueError):
        OpenAICompatPort(url, "m")


@pytest.mark.parametrize("url", ["https://api.openai.com/v1", "http://localhost:11434/v1", "http://localhost/v1",
                                 "http://127.0.0.1:8000/v1", "http://[::1]:8000/v1", "HTTPS://Api.Example.com/v1",
                                 "https://generativelanguage.googleapis.com/v1beta/openai"])
def test_base_url_accepts_https_and_loopback(url):
    assert OpenAICompatPort(url, "m").base_url == url.rstrip("/")


@pytest.mark.parametrize("url", ["http://evil.com\\@localhost/v1", "https://evil.com\\@localhost/v1",
                                 "http://localhost\\.evil.com/v1"])
def test_base_url_rejects_backslash_in_netloc(url):
    """urllib's request layer and urlsplit disagree about `\\` in the authority (urlsplit says hostname localhost
    for `http://evil.com\\@localhost`): any backslash in the netloc is refused."""
    with pytest.raises(ValueError):
        OpenAICompatPort(url, "m")
    assert OpenAICompatPort("https://user:pass@host.example/v1", "m")
