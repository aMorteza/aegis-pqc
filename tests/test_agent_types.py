import pytest


def test_default_converse_is_unsupported():
    from aegis.inference.adapters import RecordedPort
    from aegis.inference.port import PortError
    with pytest.raises(PortError) as e:
        RecordedPort([]).converse("s", [{"role": "user", "content": "x"}], None, "high")
    assert e.value.kind == "unsupported"


def test_inferred_leaves_default_empty():
    from aegis.inference.port import Inferred, InferenceMeta
    m = InferenceMeta("op", "p", "m", "m", "s", "a", "b")
    assert Inferred(value={}, meta=m).leaves == ()


def test_agent_types_shape():
    from aegis.inference.port import AgentTurn, BasePort, ToolCall, ToolSpec
    t = AgentTurn("", (ToolCall("1", "n", {}),), "tool_use", {}, "m")
    assert t.detail == "" and t.tool_calls[0].name == "n"
    assert ToolSpec("n", "d", {}).name == "n"
    assert BasePort.supports_tools is False
