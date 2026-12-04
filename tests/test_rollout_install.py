"""Task 3: the rollout helper is installed, guarded and described to the model (staged Python items only)."""
import hashlib
import os

import pytest

from aegis import rollout_helper
from aegis import scope as scopes
from aegis.inference.port import SYSTEM_PROMPTS, SYSTEM_PROMPTS_STAGED, ModelDescriptor, PortError, render_user, system_prompt
from aegis.remediate import patch as patcher
from aegis.remediate.orchestrator import Budgets, Orchestrator, _import_line
from aegis.sandbox import SandboxRunner
from test_remediate import FIX, items_for

CUTOVER_PROMPT_SHA3 = {  # pinned before this change: answer-book replays are bound to these exact prompts
    "propose_patch": "9bc862959eead3df45a9d9a8188fef994e628174a33b2e4c2a4586d6e7a72739",
    "propose_tests": "40d71630144e90848a2c74c34adacc17f1299640204fdcc3de0effd0bf0cb46a",
    "describe_change": "f22403df1226a142a5b91f93c3db6b67677f7338513c947ea11f61adc03c30e0",
}
NAME = rollout_helper.FILENAME


class _Capture:
    """Port that records the PatchRequest, then declines (HOLD). Also checks the helper is present on disk."""
    def __init__(self):
        self.reqs, self.helper_seen = [], []

    def describe(self):
        return ModelDescriptor("recorded", "capture", "1")

    def propose_patch(self, req):
        self.reqs.append(req)
        self.helper_seen.append(req.rollout and os.path.isfile(os.path.join(self.tree, req.rollout["helper_path"])))
        raise PortError("refusal", "test")


def _run(tmp_path, rollout):
    port = _Capture()
    o = Orchestrator(port, SandboxRunner(backend="none"), Budgets(patch_attempts=2), allow_unsandboxed=True,
                     scope=scopes.load(scopes.QUALIFICATION_SCOPE), rollout=rollout)
    out = tmp_path / "out"
    port.tree = str(out / "tree")
    rec = o.run(os.path.join(FIX, "token", "before"), str(out))
    return port, rec


@pytest.mark.parametrize("diff", [
    f"--- /dev/null\n+++ b/pkg/{NAME}\n@@ -0,0 +1 @@\n+x\n",
    f"--- a/pkg/{NAME}\n+++ b/pkg/{NAME}\n@@ -1 +1 @@\n-a\n+b\n",
    f"--- /dev/null\n+++ b/other/{NAME}\n@@ -0,0 +1 @@\n+x\n",
    f"--- a/pkg/{NAME}\n+++ /dev/null\n@@ -1 +0,0 @@\n-a\n",
])
def test_guard_rejects_helper_edit(diff, tmp_path):
    (w,) = items_for("token")
    res = patcher.check(diff, w, {"touches": []}, str(tmp_path))
    assert any("the rollout helper is provided by Aegis and may not be changed" in e for e in res.errors), res.errors


def test_staged_request_carries_rollout(tmp_path):
    port, rec = _run(tmp_path, "staged")
    (req,) = port.reqs[:1]
    r = req.rollout
    assert r["strategy"] == "staged" and r["helper_path"].endswith(NAME)
    assert port.helper_seen == [True] * len(port.reqs)           # on disk before the first attempt
    user, _ = render_user("propose_patch", req)
    assert r["import_line"] in user and r["helper_path"] in user
    assert system_prompt("propose_patch", req) is SYSTEM_PROMPTS_STAGED["propose_patch"]
    p = SYSTEM_PROMPTS_STAGED["propose_patch"]
    for must in ("rollout.sign(rollout.mode()", "rollout.verify(rollout.mode()", "pqc_public_key_bytes()",
                 "peer_pqc_key", "AEGIS_PQC_PEER_KEYS", "lazily", "new sibling field or header"):
        assert must in p, must
    t = SYSTEM_PROMPTS_STAGED["propose_tests"]
    assert "monkeypatch.setenv" in t and "hybrid-only" in t and "classical" in t
    assert rec["items"][0]["rollout_helper"] == r["helper_path"]


def test_cutover_request_has_no_rollout(tmp_path):
    port, rec = _run(tmp_path, "cutover")
    assert port.reqs and all(r.rollout is None for r in port.reqs)
    assert rec["items"][0]["rollout_helper"] is None
    assert not any(NAME in fs for _, _, fs in os.walk(tmp_path / "out" / "tree"))
    user, _ = render_user("propose_patch", port.reqs[0])
    assert "Rollout helper" not in user


def test_cutover_system_prompts_unchanged():
    for op, sha in CUTOVER_PROMPT_SHA3.items():
        assert hashlib.sha3_256(SYSTEM_PROMPTS[op].encode()).hexdigest() == sha, op
    assert system_prompt("propose_patch", object()) is SYSTEM_PROMPTS["propose_patch"]


def test_import_line_package_vs_flat(tmp_path):
    (tmp_path / "pkg").mkdir(); (tmp_path / "pkg" / "__init__.py").write_text("")
    (tmp_path / "flat").mkdir()
    assert _import_line(str(tmp_path), f"pkg/{NAME}") == "from . import aegis_pqc_rollout as rollout"
    assert _import_line(str(tmp_path), f"flat/{NAME}") == "import aegis_pqc_rollout as rollout"
    assert _import_line(str(tmp_path), NAME) == "import aegis_pqc_rollout as rollout"


def test_modified_helper_holds(tmp_path):
    port, rec = _run(tmp_path, "staged")
    o = Orchestrator(port, SandboxRunner(backend="none"), allow_unsandboxed=True)
    it = type("I", (), {"rollout_helper": None, "to": lambda s, *a: None})()
    tree = tmp_path / "t"; tree.mkdir()
    it.rollout_helper = rollout_helper.install(str(tree), "pkg")
    assert o._helper_modified(str(tree), it) is False
    (tree / "pkg" / NAME).write_text("tampered")
    it.verdict = ""
    assert o._helper_modified(str(tree), it) is True and it.verdict == "HOLD - rollout shape: helper file modified"
