"""The agent loop inside the orchestrator: per-turn leaves, tree binding, late-check retries, summary.

The wire-contract (side-channel) late check needs a function that emitted a classical signature into a dict field
before the patch; the `wrapper` fixture has none (its signer returns bytes, its service builds a string), so these
tests use `decoy_hmac`, whose recorded 2026-12-02 re-run patch is a side-channel hybrid that passes the applier and
the existing tests (see tests/test_wire_contract.py). The fixture's reference is staged, so items run staged: the
side-channel check runs before the rollout-shape check, and the snapshot restored between attempts holds the helper."""
import importlib.util
import json
import os
from pathlib import Path

import pytest

import _qualify_helpers as qh
import test_remediate as tr
from aegis import scope as scopes
from aegis.inference.adapters import RecordedPort
from aegis.inference.adapters.recorded_agent import RecordedAgentAdapter
from aegis.remediate.agent_loop import AgentLoopPort
from aegis.remediate.orchestrator import Budgets, Orchestrator
from aegis.sandbox import SandboxRunner

ROOT = Path(__file__).parent.parent
NAME = "decoy_hmac"
BEFORE = os.path.join(tr.FIX, NAME, "before")
BOOK = ROOT / "bench" / "qualification" / "2026-12-02-opus-5.5-in-app-rerun" / "answers" / NAME

pytest.importorskip("jsonschema")


def _work_item():
    (w,) = tr.items_for(NAME)
    return w


def side_channel_patch(wid):
    p = json.loads((BOOK / "01-propose_patch.json").read_text())
    p["work_item"] = wid
    return p


def good_patch(wid):
    """The reference (staged) patch, before -> after without the rollout helper Aegis installs itself."""
    p, _, _ = qh.reference_script(NAME)
    assert p["work_item"] == wid
    return p


def strong_tests(wid):
    _, t, _ = qh.reference_script(NAME)
    assert t["work_item"] == wid
    return t


def submit(name, args):
    return {"tool_calls": [{"name": name, "arguments": args}], "stop": "tool_use", "usage": {"input_tokens": 5}}


def orchestrate(tmp_path, port, attempts=4):
    o = Orchestrator(port, SandboxRunner(backend="none"), Budgets(patch_attempts=attempts, test_attempts=3),
                     allow_unsandboxed=True, scope=scopes.load(scopes.QUALIFICATION_SCOPE), rollout="staged")
    rec = o.run(BEFORE, str(tmp_path / "out"))
    (it,) = rec["items"]
    return rec, it


def test_off_path_side_channel_holds_without_retry(tmp_path):
    """Single-shot port (no retries_late_checks): the first late-check failure HOLDs, budget left or not."""
    w = _work_item()
    rec, it = orchestrate(tmp_path, RecordedPort([side_channel_patch(w.id)], model="recorded"), attempts=4)
    assert it["verdict"].startswith("HOLD - wire contract: billing/receipts.py:")
    states = [t["state"] for t in it["transitions"]]
    assert "RETRY" not in states and states[-2:] == ["PATCHED", "HOLD"]
    assert it["transitions"][-1]["note"] == "wire contract: 1 side-channel hybrid site(s)"
    assert it["attempts"] == 1
    assert "agent" not in it  # the run record gains no key off the loop path


def test_late_check_retry_then_ship(tmp_path, aegis_home):
    w = _work_item()
    turns = [submit("submit_patch", side_channel_patch(w.id)),
             submit("submit_patch", good_patch(w.id)),
             submit("submit_tests", strong_tests(w.id)),
             submit("submit_description", dict(tr.PR_DESC))]
    port = AgentLoopPort(RecordedAgentAdapter(turns, model="recorded-agent"))
    rec, it = orchestrate(tmp_path, port)
    assert it["verdict"] == "SHIP", it["transitions"]
    retries = [t for t in it["transitions"] if t["state"] == "RETRY"]
    assert retries and retries[0]["note"].startswith("HOLD - wire contract")
    assert it["attempts"] == 2 and it["patch_source"] == "model"
    assert it["wire_contract"] == {"checked": True, "side_channel": []}
    assert it["findings_left"] == []
    assert it["agent"]["retries"] >= 1 and it["agent"]["submits"] == 4
    assert "error" not in it["pr"], it["pr"]
    b = it["bundle"]
    assert len(it["inference"]) == b["inference_leaf_count"] == 4
    assert [(i["op"], i["phase"]) for i in it["inference"]] == [
        ("agent_turn", "patch"), ("agent_turn", "patch"), ("agent_turn", "tests"), ("agent_turn", "describe")]
    assert it["inference"][1]["feedback_sha3"] is not None
    spec = importlib.util.spec_from_file_location("aegis_verify", ROOT / "tools" / "aegis-verify.py")
    verifier = importlib.util.module_from_spec(spec); spec.loader.exec_module(verifier)
    record = json.loads((tmp_path / "out" / "tree" / ".aegis" / "attestations" / f"{w.id}.json").read_text())
    ok, checks = verifier.verify_bundle(record, {aegis_home["bundle"]})
    assert ok and checks["inference_leaf_count_matches"] and checks["merkle_root_recomputed_matches"], checks
    # The shipped tree carries the good patch only: no residue of the rejected side-channel patch.
    src = (tmp_path / "out" / "tree" / "billing" / "receipts.py").read_text()
    assert "sig_ml_dsa_65" not in src
    assert src == (Path(tr.FIX) / NAME / "after" / "billing" / "receipts.py").read_text()


def test_late_check_retries_stop_at_patch_budget(tmp_path):
    w = _work_item()
    attempts = 3
    turns = [submit("submit_patch", side_channel_patch(w.id)) for _ in range(attempts)]
    port = AgentLoopPort(RecordedAgentAdapter(turns, model="recorded-agent"))
    rec, it = orchestrate(tmp_path, port, attempts=attempts)
    assert it["verdict"].startswith("HOLD - wire contract"), it["transitions"]
    assert it["attempts"] == attempts
    retries = [t for t in it["transitions"] if t["state"] == "RETRY"]
    assert len(retries) == attempts - 1
    assert it["agent"]["retries"] == attempts - 1
    assert it["transitions"][-1] == {"state": "HOLD", "attempt": attempts,
                                     "note": "wire contract: 1 side-channel hybrid site(s)"}
    # HOLD restores the pristine tree.
    assert (tmp_path / "out" / "tree" / "billing" / "receipts.py").read_text() == \
        (Path(BEFORE) / "billing" / "receipts.py").read_text()


def test_retry_restores_post_helper_tree_exactly(tmp_path, monkeypatch):
    """Between attempts the tree is exactly the post-helper snapshot: files the rejected patch added are gone."""
    w = _work_item()
    sc = side_channel_patch(w.id)
    extra = "--- /dev/null\n+++ b/billing/pq_extra.py\n@@ -0,0 +1 @@\n+X = 1\n"
    sc["diff"] = sc["diff"] + extra
    sc["touches"] = sc["touches"] + ["billing/pq_extra.py"]
    turns = [submit("submit_patch", sc), submit("submit_patch", good_patch(w.id)),
             submit("submit_tests", strong_tests(w.id)), submit("submit_description", dict(tr.PR_DESC))]
    port = AgentLoopPort(RecordedAgentAdapter(turns, model="recorded-agent"))
    seen = []
    real = AgentLoopPort.propose_patch

    def spy(self, req):
        tree = self._explorer.root
        seen.append((os.path.exists(os.path.join(tree, "billing", "pq_extra.py")),
                     os.path.exists(os.path.join(tree, "billing", "aegis_pqc_rollout.py")),
                     Path(tree, "billing", "receipts.py").read_text()))
        return real(self, req)
    monkeypatch.setattr(AgentLoopPort, "propose_patch", spy)
    rec, it = orchestrate(tmp_path, port)
    assert it["verdict"] == "SHIP", it["transitions"]
    pristine = (Path(BEFORE) / "billing" / "receipts.py").read_text()
    assert seen == [(False, True, pristine), (False, True, pristine)]
    assert not (tmp_path / "out" / "tree" / "billing" / "pq_extra.py").exists()


def test_rule_first_patch_failing_a_late_check_is_not_retried_and_not_credited(tmp_path, monkeypatch):
    """Ruling 2: a late-check retry skips the rule-first template (it already failed that check), and the patch that
    ships after the retry is labelled as the model's, not the template's. The template here is stubbed: it promotes
    the side-channel patch through the normal guards, as _rule_attempt does with a real candidate."""
    w = _work_item()
    calls = []

    def fake_rule(self, tree, wi, it, cmd, guard):
        # A rule attempt consumes no patch attempt: re-trying it on a late-check retry would never terminate.
        assert not calls, "rule-first template re-tried on a late-check retry"
        calls.append(it.attempts)
        got, _, _ = self._try_patch(tree, wi, it, cmd, guard, side_channel_patch(wi.id))
        assert got is not None
        it.patch_source = "rule:fake"
        return got
    monkeypatch.setattr(Orchestrator, "_rule_attempt", fake_rule)
    turns = [submit("submit_patch", good_patch(w.id)), submit("submit_tests", strong_tests(w.id)),
             submit("submit_description", dict(tr.PR_DESC))]
    port = AgentLoopPort(RecordedAgentAdapter(turns, model="recorded-agent"))
    o = Orchestrator(port, SandboxRunner(backend="none"), Budgets(patch_attempts=2, test_attempts=3),
                     allow_unsandboxed=True, scope=scopes.load(scopes.QUALIFICATION_SCOPE), rollout="staged",
                     rule_first=True)
    (it,) = o.run(BEFORE, str(tmp_path / "out"))["items"]
    assert it["verdict"] == "SHIP", it["transitions"]
    assert calls == [0]
    retries = [t for t in it["transitions"] if t["state"] == "RETRY"]
    assert len(retries) == 1 and retries[0]["note"].startswith("HOLD - wire contract") and retries[0]["attempt"] == 0
    assert it["patch_source"] == "model" and it["attempts"] == 1
    assert len(it["inference"]) == it["bundle"]["inference_leaf_count"] == 3


# ------------------------------------------------------------ final-review fixes

def _verifier():
    spec = importlib.util.spec_from_file_location("aegis_verify", ROOT / "tools" / "aegis-verify.py")
    v = importlib.util.module_from_spec(spec); spec.loader.exec_module(v)
    return v


def _ship_turns(wid):
    return [submit("submit_patch", good_patch(wid)), submit("submit_tests", strong_tests(wid)),
            submit("submit_description", dict(tr.PR_DESC))]


def test_repo_symlinks_are_refused_and_hidden_by_the_bound_explorer(tmp_path, monkeypatch):
    """C1: run() copies the repo with symlinks dereferenced; the explorer it binds still refuses and hides every
    path that was a symlink in the repo (file and dir), so out-of-repo content never reaches the provider."""
    import shutil
    outside = tmp_path / "outside"
    (outside / "dir").mkdir(parents=True)
    (outside / "creds").write_text("OUTSIDE-FILE-CREDS\n")
    (outside / "dir" / "inner.txt").write_text("OUTSIDE-DIR-CREDS\n")
    repo = tmp_path / "repo"
    shutil.copytree(BEFORE, repo)
    os.symlink(outside / "creds", repo / "notes.txt")
    os.symlink(outside / "dir", repo / "billing" / "shared")
    w = _work_item()
    port = AgentLoopPort(RecordedAgentAdapter(_ship_turns(w.id), model="recorded-agent"))
    seen = []
    real = AgentLoopPort.propose_patch

    def spy(self, req):
        ex = self._explorer
        seen.append({p: ex.run("read_file_range", {"path": p}) for p in
                     ("notes.txt", "NOTES.TXT", "billing/shared/inner.txt", "billing/Shared/inner.txt")})
        seen.append(ex.run("list_files", {}).content + ex.run("find_references", {"name": "CREDS"}).content)
        return real(self, req)
    monkeypatch.setattr(AgentLoopPort, "propose_patch", spy)
    o = Orchestrator(port, SandboxRunner(backend="none"), Budgets(patch_attempts=2, test_attempts=3),
                     allow_unsandboxed=True, scope=scopes.load(scopes.QUALIFICATION_SCOPE), rollout="staged")
    o.run(str(repo), str(tmp_path / "out"))
    # The copy really did dereference them (the explorer's own symlink checks could not see them).
    assert (tmp_path / "out" / "tree" / "notes.txt").read_text() == "OUTSIDE-FILE-CREDS\n"
    assert not os.path.islink(tmp_path / "out" / "tree" / "billing" / "shared")
    reads, text = seen[0], seen[1]
    for p, r in reads.items():
        assert r.error and "OUTSIDE" not in r.content, (p, r.content)
    assert "notes.txt" not in text and "billing/shared" not in text and "OUTSIDE" not in text


def test_repo_symlinks_refused_in_every_unicode_spelling(tmp_path, monkeypatch):
    """C1 residual: a non-ASCII-named repo symlink (file and dir) is refused and hidden in both its NFC and NFD
    spellings. darwin's APFS resolves either spelling to the same file; elsewhere the second spelling does not
    resolve at all, so there is nothing to bypass."""
    import shutil
    import unicodedata
    nfc = lambda s: unicodedata.normalize("NFC", s)  # noqa: E731
    nfd = lambda s: unicodedata.normalize("NFD", s)  # noqa: E731
    fname, dname = nfc("café.txt"), nfc("résumé")
    outside = tmp_path / "outside"
    (outside / "dir").mkdir(parents=True)
    (outside / "creds").write_text("OUTSIDE-FILE-CREDS\n")
    (outside / "dir" / "inner.txt").write_text("OUTSIDE-DIR-CREDS\n")
    repo = tmp_path / "repo"
    shutil.copytree(BEFORE, repo)
    os.symlink(outside / "creds", repo / fname)
    os.symlink(outside / "dir", repo / dname)
    if not (repo / nfd(fname)).exists():
        pytest.skip("filesystem distinguishes NFC from NFD: the other spelling does not resolve")
    w = _work_item()
    port = AgentLoopPort(RecordedAgentAdapter(_ship_turns(w.id), model="recorded-agent"))
    seen = []
    real = AgentLoopPort.propose_patch
    paths = [f(p) for f in (nfc, nfd) for p in (fname, fname.upper(), dname + "/inner.txt")]

    def spy(self, req):
        ex = self._explorer
        seen.append({p: ex.run("read_file_range", {"path": p}) for p in paths})
        seen.append([ex.run("find_references", {"name": "CREDS", "path": f(dname)}) for f in (nfc, nfd)])
        seen.append(ex.run("list_files", {}).content + ex.run("find_references", {"name": "CREDS"}).content)
        return real(self, req)
    monkeypatch.setattr(AgentLoopPort, "propose_patch", spy)
    o = Orchestrator(port, SandboxRunner(backend="none"), Budgets(patch_attempts=2, test_attempts=3),
                     allow_unsandboxed=True, scope=scopes.load(scopes.QUALIFICATION_SCOPE), rollout="staged")
    o.run(str(repo), str(tmp_path / "out"))
    assert (tmp_path / "out" / "tree" / nfd(fname)).read_text() == "OUTSIDE-FILE-CREDS\n"
    reads, scoped, text = seen[0], seen[1], seen[2]
    for p, r in reads.items():
        assert r.error and "OUTSIDE" not in r.content, (p, r.content)
    for r in scoped:
        assert r.error and "OUTSIDE" not in r.content, r.content
    folded = nfc(text).casefold()
    assert "café" not in folded and "résumé" not in folded and "OUTSIDE" not in text


def test_backslash_named_repo_symlinks_refused_and_hidden(tmp_path, monkeypatch):
    """C1 follow-up: a backslash is a legal POSIX name character. A repo symlink named `x\\notes.txt` (file) or
    `y\\dir` (dir) is refused and hidden under its literal name, by name and by identity."""
    import shutil
    import sys
    if sys.platform == "win32":
        pytest.skip("backslash is the path separator on Windows")
    outside = tmp_path / "outside"
    (outside / "dir").mkdir(parents=True)
    (outside / "creds").write_text("OUTSIDE-FILE-CREDS\n")
    (outside / "dir" / "inner.txt").write_text("OUTSIDE-DIR-CREDS\n")
    repo = tmp_path / "repo"
    shutil.copytree(BEFORE, repo)
    os.symlink(outside / "creds", repo / "x\\notes.txt")
    os.symlink(outside / "dir", repo / "y\\dir")
    w = _work_item()
    port = AgentLoopPort(RecordedAgentAdapter(_ship_turns(w.id), model="recorded-agent"))
    seen = []
    real = AgentLoopPort.propose_patch

    def spy(self, req):
        ex = self._explorer
        seen.append(len(ex._ids) > 0)
        seen.append({p: ex.run("read_file_range", {"path": p}) for p in
                     ("x\\notes.txt", "x/notes.txt", "y\\dir/inner.txt", "y/dir/inner.txt")})
        seen.append(ex.run("list_files", {}).content + ex.run("find_references", {"name": "CREDS"}).content
                    + ex.run("find_references", {"name": "OUTSIDE"}).content)
        return real(self, req)
    monkeypatch.setattr(AgentLoopPort, "propose_patch", spy)
    o = Orchestrator(port, SandboxRunner(backend="none"), Budgets(patch_attempts=2, test_attempts=3),
                     allow_unsandboxed=True, scope=scopes.load(scopes.QUALIFICATION_SCOPE), rollout="staged")
    o.run(str(repo), str(tmp_path / "out"))
    assert (tmp_path / "out" / "tree" / "x\\notes.txt").read_text() == "OUTSIDE-FILE-CREDS\n"
    has_ids, reads, text = seen[0], seen[1], seen[2]
    assert has_ids
    for p, r in reads.items():
        assert r.error and "OUTSIDE" not in r.content, (p, r.content)
    assert "notes.txt" not in text and "inner.txt" not in text and "OUTSIDE" not in text, text


def test_off_path_does_not_compute_or_bind_denied(tmp_path, monkeypatch):
    """C1 stays on the loop path: a single-shot port (no bind_tree) never triggers the symlink walk."""
    from aegis.remediate import orchestrator as orch
    called = []
    monkeypatch.setattr(orch, "_repo_symlinks", lambda repo: called.append(repo) or frozenset())
    w = _work_item()
    orchestrate(tmp_path, RecordedPort([side_channel_patch(w.id)], model="recorded"), attempts=1)
    assert called == []


def test_retry_restore_failure_holds_with_pristine_tree(tmp_path, monkeypatch):
    """I4(c): an exception while restoring the post-helper snapshot between late-check retries ends in a HOLD with
    the pre-item tree restored and a run record written - never an aborted run or a partial tree."""
    import shutil
    w = _work_item()
    real = shutil.copytree

    def flaky(src, dst, *a, **k):
        if os.path.basename(str(src)) == "post_helper":
            raise OSError(28, "No space left on device")
        return real(src, dst, *a, **k)
    turns = [submit("submit_patch", side_channel_patch(w.id))] + _ship_turns(w.id)
    port = AgentLoopPort(RecordedAgentAdapter(turns, model="recorded-agent"))
    from aegis.remediate import orchestrator as orch
    monkeypatch.setattr(orch.shutil, "copytree", flaky)
    rec, it = orchestrate(tmp_path, port)
    assert it["verdict"].startswith("HOLD - "), it["transitions"]
    assert "restore" in it["verdict"]
    assert (tmp_path / "out" / "remediation-run.json").exists()
    assert (tmp_path / "out" / "tree" / "billing" / "receipts.py").read_text() == \
        (Path(BEFORE) / "billing" / "receipts.py").read_text()
    assert not (tmp_path / "out" / "tree" / "billing" / "aegis_pqc_rollout.py").exists()


def test_describe_hold_keeps_turn_leaves_in_the_bundle(tmp_path, aegis_home):
    """I5: describe_change HOLDs (turn budget) on an item whose patch and tests pass: the item SHIPs and the bundle
    binds the describe conversation's turns (they read the repo and went to the provider)."""
    from aegis.remediate.agent_loop import LoopBudgets
    w = _work_item()
    explore = {"tool_calls": [{"name": "list_files", "arguments": {}}], "stop": "tool_use", "usage": {}}
    turns = _ship_turns(w.id)[:2] + [explore, explore]
    port = AgentLoopPort(RecordedAgentAdapter(turns, model="recorded-agent"), LoopBudgets(max_turns=2))
    rec, it = orchestrate(tmp_path, port)
    assert it["verdict"] == "SHIP", it["transitions"]
    assert it["pr"]["error"].startswith("HOLD - budget"), it["pr"]
    b = it["bundle"]
    phases = [(i["op"], i.get("phase")) for i in it["inference"]]
    assert phases == [("agent_turn", "patch"), ("agent_turn", "tests"),
                      ("agent_turn", "describe"), ("agent_turn", "describe")]
    assert len(it["inference"]) == b["inference_leaf_count"] == 4
    record = json.loads((tmp_path / "out" / "tree" / ".aegis" / "attestations" / f"{w.id}.json").read_text())
    ok, checks = _verifier().verify_bundle(record, {aegis_home["bundle"]})
    assert ok and checks["inference_leaf_count_matches"] and checks["merkle_root_recomputed_matches"], checks


def test_patch_hold_records_turn_leaves_in_the_run_record(tmp_path):
    """I5: a patch-phase HOLD out of the loop (decline) keeps its turns in the run record (no bundle is made)."""
    w = _work_item()
    turns = [{"tool_calls": [{"name": "list_files", "arguments": {}}], "stop": "tool_use", "usage": {}},
             submit("decline", {"reason": "cannot"})]
    port = AgentLoopPort(RecordedAgentAdapter(turns, model="recorded-agent"))
    rec, it = orchestrate(tmp_path, port)
    assert it["verdict"].startswith("HOLD - refusal: declined"), it["verdict"]
    assert [(i["op"], i["phase"], i["turn"]) for i in it["inference"]] == [("agent_turn", "patch", 1),
                                                                          ("agent_turn", "patch", 2)]
    assert it["bundle"] is None
