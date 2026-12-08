"""Task 3: the rollout helper is installed, guarded and described to the model (staged Python items only)."""
import hashlib
import os
import shutil

import pytest

from aegis import rollout_helper
from aegis import scope as scopes
from aegis.inference.port import SYSTEM_PROMPTS, SYSTEM_PROMPTS_STAGED, ModelDescriptor, PortError, render_user, system_prompt
from aegis.remediate import patch as patcher
from aegis.remediate.orchestrator import Budgets, ItemRun, Orchestrator, _import_line, tree_sha3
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
    "--- /dev/null\n+++ b/pkg/aegis_pqc_rollout/__init__.py\n@@ -0,0 +1 @@\n+x\n",   # package dir shadows the module
    "--- /dev/null\n+++ b/pkg/aegis_pqc_rollout.pyi\n@@ -0,0 +1 @@\n+x\n",
    "--- a/pkg/AEGIS_PQC_ROLLOUT.PY\n+++ b/pkg/AEGIS_PQC_ROLLOUT.PY\n@@ -1 +1 @@\n-a\n+b\n",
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
    o = Orchestrator(None, SandboxRunner(backend="none"), allow_unsandboxed=True)
    it = type("I", (), {"rollout_helper": None, "to": lambda s, *a: None})()
    tree = tmp_path / "t"; tree.mkdir()
    it.rollout_helper = rollout_helper.install(str(tree), "pkg")
    assert o._helper_modified(str(tree), it) is False
    (tree / "pkg" / NAME).write_text("tampered")
    it.verdict = ""
    assert o._helper_modified(str(tree), it) is True and it.verdict == "HOLD - rollout shape: helper file modified"


def test_run_item_holds_when_patch_phase_leaves_helper_modified(tmp_path, monkeypatch):
    port = _Capture()
    o = Orchestrator(port, SandboxRunner(backend="none"), Budgets(patch_attempts=1), allow_unsandboxed=True,
                     scope=scopes.load(scopes.QUALIFICATION_SCOPE), rollout="staged")

    def tamper(self, tree, w, it, cmd, guard=None):
        with open(os.path.join(tree, it.rollout_helper), "w") as f:
            f.write("tampered")
        return "diff"
    monkeypatch.setattr(Orchestrator, "_patch_phase", tamper)
    rec = o.run(os.path.join(FIX, "token", "before"), str(tmp_path / "out"))
    (it,) = rec["items"]
    assert it["state"] == "HOLD" and it["verdict"] == "HOLD - rollout shape: helper file modified"
    # a HOLD leaves the output tree as it was before the item: no helper at all, tampered or pristine
    out = tmp_path / "out" / "tree"
    assert not (out / it["rollout_helper"]).exists()
    assert tree_sha3(str(out)) == tree_sha3(os.path.join(FIX, "token", "before"))


def test_helper_removed_when_no_patch_accepted(tmp_path):
    port, rec = _run(tmp_path, "staged")          # the model declines: HOLD, no accepted patch
    assert rec["items"][0]["state"] == "HOLD"
    assert not any(NAME in fs for _, _, fs in os.walk(tmp_path / "out" / "tree"))


def test_incomplete_covers_feedback_is_mode_aware(tmp_path):
    from aegis.inference.port import InferenceMeta, Inferred

    class P:
        def propose_tests(self, req):
            meta = InferenceMeta("propose_tests", "t", "m", "m", "s", "a", "b")
            return Inferred({"files": [], "covers": {"x": False}}, meta)
    (w,) = items_for("token")
    for helper, expect in ((None, "classical-only rejection."), (f"pkg/{NAME}", "required in hybrid-only mode")):
        o = Orchestrator(P(), SandboxRunner(backend="none"), Budgets(test_attempts=1), allow_unsandboxed=True)
        it = ItemRun(w.id, w.policy.id, w.language, w.directory, [])
        it.rollout_helper = helper
        tree = tmp_path / ("t" + str(bool(helper))); 
        shutil.copytree(os.path.join(FIX, "token", "before"), tree)
        o._test_phase(str(tree), str(tree), w, it, ["true"], "diff", [])
        retry = [t["note"] for t in it.transitions if t["state"] == "RETRY"]
        assert retry and expect in retry[0], retry


def test_model_test_file_under_helper_name_rejected(tmp_path):
    (w,) = items_for("token")
    o = Orchestrator(None, SandboxRunner(backend="none"), allow_unsandboxed=True)
    files = [{"path": "tests/aegis_pqc_rollout/test_x.py", "content": "def test_x(): pass\n"},
             {"path": "tests/test_ok.py", "content": "def test_x(): pass\n"}]
    errs = o._check_test_files(str(tmp_path), w, files)
    assert len(errs) == 1 and "the rollout helper is provided by Aegis and may not be changed" in errs[0]


def test_shape_hold_restores_pristine_tree_for_later_items(tmp_path, monkeypatch):
    """A patch promoted into the shared tree and then HELD at the rollout shape check is rolled back: the next item
    in the same run sees the pristine file (and no helper), and the output tree equals the source."""
    from aegis.remediate import orchestrator as orch_mod
    src = os.path.join(FIX, "staged_services", "before")
    seen = []

    def fake_patch(self, tree, w, it, cmd, guard=None):
        seen.append({p: open(os.path.join(tree, p)).read() if os.path.exists(os.path.join(tree, p)) else None
                     for p in ("signer/service.py", f"signer/{NAME}")})
        if list(w.files) == ["signer/service.py"]:
            with open(os.path.join(tree, "signer", "service.py"), "a") as f:
                f.write("\naegis_pqc_rollout = None\n")
            it.to("PATCHED")
            return "diff"
        it.to("HOLD", "declined"); it.verdict = "HOLD - declined"
        return None
    monkeypatch.setattr(Orchestrator, "_patch_phase", fake_patch)
    monkeypatch.setattr(orch_mod.rescan, "uncovered", lambda *a: [])
    o = Orchestrator(None, SandboxRunner(backend="none"), allow_unsandboxed=True,
                     scope=scopes.load(scopes.QUALIFICATION_SCOPE), rollout="staged")
    o.port = type("P", (), {"describe": lambda s: ModelDescriptor("recorded", "x", "1")})()
    rec = o.run(src, str(tmp_path / "out"))
    first, second = rec["items"]
    assert first["verdict"].startswith("HOLD - rollout shape:"), first["verdict"]
    assert "helper shadowed" in first["verdict"]
    pristine = open(os.path.join(src, "signer", "service.py")).read()
    assert len(seen) == 2 and seen[1] == {"signer/service.py": pristine, f"signer/{NAME}": None}
    assert tree_sha3(str(tmp_path / "out" / "tree")) == tree_sha3(src)


def test_unsigned_bundle_hold_leaves_tree_pristine(tmp_path, monkeypatch):
    """Any HOLD after promotion restores the tree, the unsigned-bundle HOLD included (no attestation is left)."""
    def fake_patch(self, tree, w, it, cmd, guard=None):
        with open(os.path.join(tree, "token_service.py"), "a") as f:
            f.write("\n# change\n")
        return "diff"
    monkeypatch.setattr(Orchestrator, "_patch_phase", fake_patch)
    from aegis.remediate import orchestrator as orch_mod
    monkeypatch.setattr(orch_mod.rescan, "uncovered", lambda *a: [])
    monkeypatch.setattr(orch_mod.mutgen, "generate", lambda *a: [type("M", (), dict(
        id="m1", fingerprint="f", operator="op", path="token_service.py", line=1, description="d"))()])
    monkeypatch.setattr(Orchestrator, "_test_phase", lambda self, *a: {
        "work_item": "x", "total_mutants": 1, "killed": 1, "kill_rate": 1.0, "required_kill_rate": 1.0,
        "passed": True, "operators": {"op": 1}, "mutants": ["f"], "equivalent_mutants": [], "new_tests": []})
    monkeypatch.setattr(Orchestrator, "_describe", lambda self, *a: None)
    monkeypatch.setattr(orch_mod.attest, "bundle", lambda *a, **k: {"verdict": "HOLD - bundle unsigned (test)"})
    o = Orchestrator(None, SandboxRunner(backend="none"), allow_unsandboxed=True,
                     scope=scopes.load(scopes.QUALIFICATION_SCOPE), rollout="cutover")
    o.port = type("P", (), {"describe": lambda s: ModelDescriptor("recorded", "x", "1")})()
    src = os.path.join(FIX, "token", "before")
    (it,) = o.run(src, str(tmp_path / "out"))["items"]
    assert it["state"] == "HOLD" and it["verdict"] == "HOLD - bundle unsigned (test)"
    out = tmp_path / "out" / "tree"
    assert not (out / ".aegis" / "attestations").exists()
    assert tree_sha3(str(out)) == tree_sha3(src)


def test_request_names_suppressed_findings_kept_out(tmp_path):
    import json
    from aegis.scanner import scan_path
    src = tmp_path / "src"
    shutil.copytree(os.path.join(FIX, "token", "before"), src)
    (w,) = items_for("token")
    ids = [f for f in scan_path(str(src))["findings"] if f.get("id") in w.findings]
    assert len(ids) > 1
    kept = ids[-1]
    (src / ".aegis").mkdir(exist_ok=True)
    (src / ".aegis" / "suppressions.json").write_text(json.dumps({"version": 1, "suppressions": [
        {"id": kept["id"], "reason": "verified by an external relay", "expires": "2099-01-01", "author": "ops"}]}))
    port = _Capture()
    o = Orchestrator(port, SandboxRunner(backend="none"), Budgets(patch_attempts=1), allow_unsandboxed=True,
                     scope=scopes.load(scopes.QUALIFICATION_SCOPE), rollout="staged")
    port.tree = str(tmp_path / "out" / "tree")
    o.run(str(src), str(tmp_path / "out"))
    (req,) = port.reqs
    assert [why for _, why in req.kept] == ["suppressed: verified by an external relay"]
    assert req.kept[0][0].startswith(f"{kept['file']}:{kept['line']} ") and req.in_item
    assert "verified by an external relay" in render_user("propose_patch", req)[0]


def test_request_without_suppressions_keeps_nothing_out(tmp_path):
    port, _ = _run(tmp_path, "staged")
    assert port.reqs[0].in_item and port.reqs[0].kept == ()
