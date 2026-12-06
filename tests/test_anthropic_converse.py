from types import SimpleNamespace as NS

from aegis.inference.adapters import AnthropicPort
from aegis.inference.port import ToolSpec


class FakeMessages:
    def __init__(self, resp): self.resp, self.kwargs = resp, None
    def create(self, **kw): self.kwargs = kw; return self.resp


def fake_client(resp):
    msgs, beta = FakeMessages(resp), FakeMessages(resp)
    return NS(messages=msgs, beta=NS(messages=beta)), msgs, beta


def mk(stop="end_turn", content=(), model="claude-opus-5-5", category=None):
    return NS(stop_reason=stop, content=list(content), model=model,
              usage=NS(input_tokens=7, output_tokens=3),
              stop_details=NS(category=category) if stop == "refusal" else None)


TOOLS = [ToolSpec("read_file", "Read a file", {"type": "object", "properties": {"path": {"type": "string"}}})]
MSGS = [
    {"role": "user", "content": "go"},
    {"role": "assistant", "content": "looking", "tool_calls": [
        {"id": "t1", "name": "read_file", "arguments": {"path": "a"}},
        {"id": "t2", "name": "read_file", "arguments": {"path": "b"}}]},
    {"role": "tool", "tool_call_id": "t1", "name": "read_file", "content": "A"},
    {"role": "tool", "tool_call_id": "t2", "name": "read_file", "content": "B"},
    {"role": "user", "content": "more"},
    {"role": "assistant", "content": "", "tool_calls": []},
    {"role": "tool", "tool_call_id": "t3", "name": "read_file", "content": "C"},
]


def test_request_shape():
    client, msgs, beta = fake_client(mk(content=[NS(type="text", text="hi")]))
    p = AnthropicPort(client=client)
    assert p.supports_tools is True
    p.converse("sys", MSGS, TOOLS, "high")
    kw = beta.kwargs
    assert msgs.kwargs is None and kw["fallbacks"] == "default"
    assert kw["system"] == "sys"
    assert kw["output_config"] == {"effort": "high"}
    assert kw["tools"] == [{"name": "read_file", "description": "Read a file", "input_schema": TOOLS[0].parameters}]
    m = kw["messages"]
    assert m[0] == {"role": "user", "content": "go"}
    assert m[1] == {"role": "assistant", "content": [
        {"type": "text", "text": "looking"},
        {"type": "tool_use", "id": "t1", "name": "read_file", "input": {"path": "a"}},
        {"type": "tool_use", "id": "t2", "name": "read_file", "input": {"path": "b"}}]}
    assert m[2] == {"role": "user", "content": [
        {"type": "tool_result", "tool_use_id": "t1", "content": "A"},
        {"type": "tool_result", "tool_use_id": "t2", "content": "B"}]}
    assert m[3] == {"role": "user", "content": "more"}
    assert m[4] == {"role": "assistant", "content": [{"type": "text", "text": "(no output)"}]}
    assert m[5] == {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t3", "content": "C"}]}
    assert len(m) == 6


def test_no_fallbacks_platform_and_no_tools_key():
    client, msgs, beta = fake_client(mk(content=[NS(type="text", text="{}")]))
    AnthropicPort(platform="bedrock", client=client).converse("s", [{"role": "user", "content": "x"}], None, "low")
    assert beta.kwargs is None
    assert "tools" not in msgs.kwargs and msgs.kwargs["output_config"] == {"effort": "low"}


def test_tool_use_turn():
    r = mk("tool_use", [NS(type="text", text="a"), NS(type="text", text="b"),
                        NS(type="tool_use", id="x", name="read_file", input={"path": "p"})], model="m2")
    client, _, _ = fake_client(r)
    t = AnthropicPort(client=client).converse("s", [{"role": "user", "content": "x"}], TOOLS, "low")
    assert t.stop == "tool_use" and t.text == "ab" and t.model_answered == "m2"
    assert [(c.id, c.name, c.arguments) for c in t.tool_calls] == [("x", "read_file", {"path": "p"})]
    assert t.usage == {"input_tokens": 7, "output_tokens": 3}


def test_end_turn_refusal_and_other():
    for stop, want in (("end_turn", "complete"), ("refusal", "refusal"), ("max_tokens", "max_tokens"),
                       ("pause_turn", "other")):
        client, _, _ = fake_client(mk(stop, [NS(type="text", text="done")], category="cyber"))
        t = AnthropicPort(client=client).converse("s", [{"role": "user", "content": "x"}], TOOLS, "low")
        assert t.stop == want and t.tool_calls == ()
        if stop == "refusal":
            assert "cyber" in t.detail
