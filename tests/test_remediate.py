"""Remediation v1, week 2: work items, context, patch applier, orchestrator (recorded model, no network)."""
import difflib
import json
import os
import shutil
from pathlib import Path

import pytest

pytest.importorskip("jsonschema")

from aegis.inference.adapters import RecordedPort
from aegis.remediate import patch as patcher
from aegis.remediate.context import build_context
from aegis.remediate.orchestrator import GATE_PENDING, Budgets, Orchestrator
from aegis.remediate.workitems import plan_work_items
from aegis.sandbox import SandboxRunner
from aegis.scanner import scan_path

FIX = os.path.join(os.path.dirname(__file__), "fixtures", "remediation")


def tree_files(root):
    out = {}
    for d, dirs, files in os.walk(root):
        dirs[:] = [x for x in dirs if x != "__pycache__"]
        for f in files:
            p = os.path.join(d, f)
            out[os.path.relpath(p, root).replace("\\", "/")] = Path(p).read_text()
    return out


def make_diff(before_root, after_root):
    b, a = tree_files(before_root), tree_files(after_root)
    chunks = []
    for path in sorted(set(a) | set(b)):
        if b.get(path) == a.get(path):
            continue
        old = "/dev/null" if path not in b else f"a/{path}"
        chunks += difflib.unified_diff(b.get(path, "").splitlines(True), a.get(path, "").splitlines(True), old, f"b/{path}")
    return "".join(chunks), sorted(p for p in set(a) | set(b) if b.get(p) != a.get(p))


def proposal(work_item, diff, touches, deps=()):
    return {"work_item": work_item, "diff": diff, "touches": touches,
            "new_dependencies": [{"ecosystem": "pypi", "name": d, "version": "1.0.0"} for d in deps],
            "key_material_changes": [{"kind": "new-keypair", "algorithm": "ML-DSA-65", "persisted_via": "KeyStore"}],
            "api_preserved": True, "rationale": "hybrid"}


def items_for(name):
    return plan_work_items(scan_path(os.path.join(FIX, name, "before")))


def orch(script, attempts=4):
    port = RecordedPort(script)
    return Orchestrator(port, SandboxRunner(backend="none"), Budgets(patch_attempts=attempts), allow_unsandboxed=True), port


# ------------------------------------------------------------ planning and context

def test_work_items_cluster_by_policy_and_directory():
    (w,) = items_for("wrapper")
    assert w.policy.id.startswith("ED25519") and w.directory == "auth" and w.files == ("auth/signer.py",)
    assert w.allowed_paths == ("auth/",) and w.id.startswith("wi-")


def test_context_includes_target_and_referencing_tests():
    (w,) = items_for("wrapper")
    paths = [f.path for f in build_context(os.path.join(FIX, "wrapper", "before"), w)]
    assert paths[0] == "auth/signer.py" and "tests/test_service.py" in paths


# ------------------------------------------------------------ patch applier

@pytest.fixture
def wrapper_copy(tmp_path):
    dst = tmp_path / "tree"
    shutil.copytree(os.path.join(FIX, "wrapper", "before"), dst)
    return str(dst)


def test_applier_applies_good_multifile_patch_with_new_file(wrapper_copy):
    (w,) = items_for("wrapper")
    diff, touches = make_diff(os.path.join(FIX, "wrapper", "before"), os.path.join(FIX, "wrapper", "after"))
    res = patcher.apply(diff, w, proposal(w.id, diff, touches, ["pqcrypto"]), wrapper_copy)
    assert res.ok, res.errors
    assert os.path.exists(os.path.join(wrapper_copy, "auth", "hybrid.py"))


@pytest.mark.parametrize("mutate,expect", [
    (lambda d: d.replace("+++ b/auth/signer.py", "+++ b/../evil.py"), "unsafe path"),
    (lambda d: d.replace("+++ b/auth/signer.py", "+++ /dev/null"), "deleting files"),
    (lambda d: "--- a/tests/test_service.py\n+++ b/tests/test_service.py\n@@ -1 +1 @@\n-x\n+y\n" + d, "test files"),
    (lambda d: "--- a/.github/workflows/ci.yml\n+++ b/.github/workflows/ci.yml\n@@ -1 +1 @@\n-x\n+y\n" + d, "CI/build"),
    (lambda d: "--- a/service.py\n+++ b/service.py\n@@ -1 +1 @@\n-x\n+y\n" + d, "outside the work item"),
    (lambda d: "diff --git a/auth/signer.py b/auth/signer.py\nold mode 100644\nnew mode 100755\n" + d, "not allowed"),
    (lambda d: d + "GIT binary patch\nliteral 0\n", "binary"),
    (lambda d: "rm -rf /\n", "no file headers"),
])
def test_applier_rejections(wrapper_copy, mutate, expect):
    (w,) = items_for("wrapper")
    diff, touches = make_diff(os.path.join(FIX, "wrapper", "before"), os.path.join(FIX, "wrapper", "after"))
    bad = mutate(diff)
    res = patcher.check(bad, w, proposal(w.id, bad, touches, ["pqcrypto"]), wrapper_copy)
    assert not res.ok and any(expect in e for e in res.errors), res.errors
    assert Path(wrapper_copy, "auth", "signer.py").read_text() == Path(FIX, "wrapper", "before", "auth", "signer.py").read_text()


def test_applier_rejects_undeclared_touches_and_unlisted_deps(wrapper_copy):
    (w,) = items_for("wrapper")
    diff, touches = make_diff(os.path.join(FIX, "wrapper", "before"), os.path.join(FIX, "wrapper", "after"))
    res = patcher.check(diff, w, proposal(w.id, diff, touches[:1], ["leftpad"]), wrapper_copy)
    assert any("declared touches" in e for e in res.errors) and any("leftpad" in e for e in res.errors)


def test_manifest_may_only_gain_allowlisted_deps():
    (w,) = items_for("wrapper")
    ok = "--- a/requirements.txt\n+++ b/requirements.txt\n@@ -1 +1,2 @@\n cryptography\n+pqcrypto==1.0.0\n"
    bad = "--- a/requirements.txt\n+++ b/requirements.txt\n@@ -1 +1,2 @@\n cryptography\n+evil-pkg==6.6.6\n"
    assert patcher._check_manifest(ok, "requirements.txt", w.language) == []
    assert patcher._check_manifest(bad, "requirements.txt", w.language)


# ------------------------------------------------------------ orchestrator

def run(tmp_path, name, script, attempts=4):
    o, port = orch(script, attempts)
    rec = o.run(os.path.join(FIX, name, "before"), str(tmp_path / "out"))
    return rec, port


def good_script(name):
    (w,) = items_for(name)
    diff, touches = make_diff(os.path.join(FIX, name, "before"), os.path.join(FIX, name, "after"))
    return w, proposal(w.id, diff, touches, ["pqcrypto"])


@pytest.mark.parametrize("name", ["wrapper", "token"])
def test_orchestrator_patches_via_model_path(tmp_path, name):
    w, p = good_script(name)
    rec, _ = run(tmp_path, name, [p])
    (it,) = rec["items"]
    assert rec["baseline_tests_pass"] and it["state"] == "PATCHED" and it["attempts"] == 1
    assert it["verdict"] == GATE_PENDING and not it["verdict"].startswith("SHIP")
    assert it["inference"][0]["op"] == "propose_patch" and it["inference"][0]["work_item"] == w.id
    out_tree = tmp_path / "out" / "tree"
    assert "ml_dsa_65" in (out_tree / ("auth/signer.py" if name == "wrapper" else "hybrid_signer.py")).read_text()
    saved = json.loads((tmp_path / "out" / "remediation-run.json").read_text())
    assert saved["items"][0]["state"] == "PATCHED"


def test_orchestrator_retries_with_deterministic_feedback(tmp_path):
    _w, good = good_script("wrapper")
    broken = json.loads(json.dumps(good))
    broken["diff"] = good["diff"].replace("+    if n != 64:", "+    if n != 63:")
    assert broken["diff"] != good["diff"]
    rec, port = run(tmp_path, "wrapper", [broken, good])
    (it,) = rec["items"]
    assert it["state"] == "PATCHED" and it["attempts"] == 2
    second_prompt = port.calls[1]["user"]
    assert "Existing tests failed after applying your patch" in second_prompt and "test_roundtrip" in second_prompt


def test_rejected_patches_exhaust_budget_and_hold(tmp_path):
    _w, good = good_script("wrapper")
    evil = dict(good, diff="--- a/tests/test_service.py\n+++ b/tests/test_service.py\n@@ -1 +1 @@\n-import os, sys\n+import os\n",
                touches=["tests/test_service.py"])
    rec, port = run(tmp_path, "wrapper", [evil, evil], attempts=2)
    (it,) = rec["items"]
    assert it["state"] == "HOLD" and it["verdict"].startswith("HOLD - budget")
    assert "test files may not be changed" in port.calls[1]["user"]
    # working tree untouched
    assert (tmp_path / "out" / "tree" / "tests" / "test_service.py").read_text().startswith("import os, sys")


def test_refusal_holds_immediately(tmp_path):
    rec, port = run(tmp_path, "wrapper", [{"__stop__": "refusal"}])
    (it,) = rec["items"]
    assert it["state"] == "HOLD" and it["verdict"].startswith("HOLD - refusal") and len(port.calls) == 1


def test_red_baseline_holds_everything(tmp_path):
    src = tmp_path / "src"
    shutil.copytree(os.path.join(FIX, "wrapper", "before"), src)
    (src / "tests" / "test_broken.py").write_text("def test_fails():\n    assert False\n")
    o, port = orch([])
    rec = o.run(str(src), str(tmp_path / "out"))
    assert not rec["baseline_tests_pass"] and rec["items"][0]["verdict"] == "HOLD - existing tests fail before any change"
    assert port.calls == []


def test_unisolated_runs_refused_by_default(tmp_path):
    o = Orchestrator(RecordedPort([]), SandboxRunner(backend="none"))
    with pytest.raises(PermissionError):
        o.run(os.path.join(FIX, "wrapper", "before"), str(tmp_path / "out"))
