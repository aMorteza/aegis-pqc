import pytest

pytest.importorskip("jsonschema")

from aegis.inference.adapters import RecordedPort
from aegis.remediate.orchestrator import Budgets, Orchestrator
from aegis.sandbox import SandboxResult

from test_remediate import FIX  # noqa: E402
import os
import shutil


class FakeSandbox:
    backend = "none"

    def __init__(self, result):
        self.result = result

    def run(self, tree, cmd, deps=None, **kw):
        return self.result


def test_orchestrator_hold_reason_names_failing_tests(tmp_path):
    src = tmp_path / "src"
    shutil.copytree(os.path.join(FIX, "wrapper", "before"), src)
    out = "FAILED t::b - x\nFAILED t::a\n2 failed, 4 passed in 0.2s\n"
    sb = FakeSandbox(SandboxResult(1, out, "", False, True, "none"))
    o = Orchestrator(RecordedPort([]), sb, Budgets(patch_attempts=1), allow_unsandboxed=True)
    rec = o.run(str(src), str(tmp_path / "out"))
    assert rec["items"][0]["verdict"] == "HOLD - existing tests fail before any change (2 failing: t::a, t::b)"
    assert rec["baseline"]["failing"] == ["t::a", "t::b"] and rec["baseline"]["passed"] == 4
    assert rec["baseline_tests_pass"] is False
