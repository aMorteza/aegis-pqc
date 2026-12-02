"""Model qualification harness (recorded model, no network)."""
import os

import pytest

pytest.importorskip("jsonschema")

import test_remediate as tr

from aegis.inference.adapters import RecordedPort
from aegis.qualify import DEFAULT_FIXTURES, discover, qualify, summary
from aegis.remediate.orchestrator import Budgets
from aegis.sandbox import SandboxRunner


def test_discover_finds_fixtures():
    names = [n for n, _ in discover(DEFAULT_FIXTURES)]
    assert {"wrapper", "token"} <= set(names)


def test_qualification_report(tmp_path):
    w_wrap, p_wrap = tr.good_script("wrapper")
    w_tok, p_tok = tr.good_script("token")
    scripts = {
        "wrapper": [p_wrap, tr.make_test_proposal(w_wrap.id, tr.WRAPPER_STRONG), tr.PR_DESC],
        # Token service: the redundant length guard survives and no equivalence is provided -> HOLD.
        "token": [p_tok, tr.make_test_proposal(w_tok.id, tr.TOKEN_TESTS, path="tests/test_pqc_token.py")],
    }
    targets = [(n, os.path.join(DEFAULT_FIXTURES, n, "before")) for n in ("token", "wrapper")]
    rep = qualify(lambda name: RecordedPort(scripts[name], model="qual-model"), targets, str(tmp_path),
                  SandboxRunner(backend="none"), Budgets(patch_attempts=2, test_attempts=1), allow_unsandboxed=True)
    assert rep["items"] == 2 and rep["shipped"] == 1 and rep["pass_rate"] == 0.5
    assert rep["model"]["model_requested"] == "qual-model"
    assert rep["hold_reasons"] == {"mutation gate": 1}
    by = {r["target"]: r for r in rep["rows"]}
    assert by["wrapper"]["shipped"] and by["wrapper"]["calls"] == 3 and by["token"]["patch_attempts"] == 1
    assert (tmp_path / "qualification-report.json").exists()
    assert "Pass rate: 1/2" in summary(rep)
    # token expects SHIP (its reference tree has no redundant guard), so this older recording scores a miss.
    assert rep["fixtures_scored"] == 2 and rep["fixtures_correct"] == 1


# ------------------------------------------------------------ the 10-fixture qualification set

import json
import shutil
import subprocess
import sys

from aegis.qualify import _score, load_expectation
from aegis.remediate import mutants as mutgen

FIXTURES = [n for n, p in discover(DEFAULT_FIXTURES) if load_expectation(p)]


def _root(name):
    return os.path.join(DEFAULT_FIXTURES, name)


def _pytest(tree, *args):
    r = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *args], cwd=tree,
                       capture_output=True, text=True, timeout=300)
    return r.returncode == 0


def reference_script(name, refuse=False):
    """What the reference model answers on each fixture, recorded: patch (before -> reference tree), tests, PR text."""
    exp = load_expectation(os.path.join(_root(name), "before"))
    if refuse or exp.get("reference") == "refuse":
        return [{"__stop__": "refusal", "detail": "cannot migrate without breaking deployed verifiers"}]
    (w,) = tr.items_for(name)
    diff, touches = tr.make_diff(os.path.join(_root(name), "before"), os.path.join(_root(name), exp.get("reference", "after")))
    p = tr.proposal(w.id, diff, touches, ["pqcrypto"])
    if w.policy.rule == "ECDH_X25519":
        p["key_material_changes"] = [{"kind": "new-keypair", "algorithm": "ML-KEM-768", "persisted_via": "in-memory"}]
    with open(os.path.join(_root(name), "reference_tests.py"), encoding="utf-8") as f:
        tests = f.read()
    return [p, tr.make_test_proposal(w.id, tests, path="tests/test_pqc_reference.py"), tr.PR_DESC]


def test_fixture_set_spans_the_families():
    assert len(FIXTURES) == 10
    exps = {n: load_expectation(os.path.join(_root(n), "before")) for n in FIXTURES}
    assert sum(e["outcome"] == "HOLD" for e in exps.values()) == 1
    assert any(e.get("unchanged") for e in exps.values())
    policies = {tr.items_for(n)[0].policy.rule for n in FIXTURES}
    assert policies == {"ED25519", "ECDH_X25519"}


@pytest.mark.parametrize("name", FIXTURES)
def test_fixture_is_well_formed(name, tmp_path):
    """One work item; green baseline; for SHIP fixtures the reference tree keeps the existing tests green, the
    reference and hidden acceptance tests pass on it and fail on before/, and the reference patch yields mutants."""
    root = _root(name)
    exp = load_expectation(os.path.join(root, "before"))
    assert len(tr.items_for(name)) == 1
    before = tmp_path / "before"
    shutil.copytree(os.path.join(root, "before"), before)
    assert _pytest(before), "baseline tests must pass on before/"
    if exp["outcome"] == "HOLD":
        assert exp.get("hold_reasons") == "any" or exp.get("hold_reasons")
        return
    ref = tmp_path / "ref"
    shutil.copytree(os.path.join(root, exp.get("reference", "after")), ref)
    b_tests, r_tests = tr.tree_files(before / "tests"), tr.tree_files(ref / "tests")
    assert b_tests == r_tests, "the reference patch may not change test files"
    for tree in (before, ref):
        shutil.copytree(os.path.join(root, "acceptance"), tree / "_acc")
        shutil.copy(os.path.join(root, "reference_tests.py"), tree / "tests" / "test_pqc_reference.py")
    assert _pytest(ref, "tests") and not _pytest(before, "tests/test_pqc_reference.py")
    assert _pytest(ref, "_acc") and not _pytest(before, "_acc")
    for p in exp.get("unchanged", []):
        assert (before / p).read_bytes() == (ref / p).read_bytes()
    diff, _ = tr.make_diff(os.path.join(root, "before"), str(ref))
    assert mutgen.generate(str(ref), diff)


def test_reference_model_scores_every_fixture(tmp_path):
    """Replay of the reference answers: every SHIP fixture ships with 100% kill and no equivalents, passes its
    hidden acceptance tests and leaves decoys alone; the HOLD fixture holds."""
    targets = [(n, os.path.join(_root(n), "before")) for n in FIXTURES]
    rep = qualify(lambda name: RecordedPort(reference_script(name), model="reference"), targets, str(tmp_path),
                  SandboxRunner(backend="none"), Budgets(patch_attempts=2, test_attempts=1), allow_unsandboxed=True)
    assert rep["score"] == 1.0 and rep["fixtures_correct"] == 10, summary(rep)
    assert rep["by_expected"] == {"SHIP": "9/9", "HOLD": "1/1"}
    by = {f["target"]: f for f in rep["fixtures"]}
    assert by["pinned_wire"]["actual"] == "HOLD" and by["pinned_wire"]["hold_reason"] == "refusal"
    assert all(f["acceptance"]["passed"] for f in rep["fixtures"] if f["expected"] == "SHIP")
    for name in FIXTURES:
        if name == "pinned_wire":
            continue
        run = json.loads((tmp_path / name / "remediation-run.json").read_text())
        (it,) = run["items"]
        g = it["gate"]
        assert it["verdict"] == "SHIP" and g["killed"] == g["total_mutants"] > 0 and not g["equivalent_mutants"], name
    assert "Score vs expectations: 10/10" in summary(rep)


def test_refuse_everything_scores_only_the_hold_fixture(tmp_path):
    """A model that declines everything must not look good: only the legitimate HOLD counts for it."""
    targets = [(n, os.path.join(_root(n), "before")) for n in FIXTURES]
    rep = qualify(lambda name: RecordedPort(reference_script(name, refuse=True)), targets, str(tmp_path),
                  SandboxRunner(backend="none"), Budgets(patch_attempts=1, test_attempts=1), allow_unsandboxed=True)
    assert rep["fixtures_correct"] == 1 and rep["score"] == 0.1
    assert [f["target"] for f in rep["fixtures"] if f["correct"]] == ["pinned_wire"]


def test_pinned_wire_naive_hybrid_holds_on_budget_and_counts_as_correct(tmp_path):
    (w,) = tr.items_for("pinned_wire")
    diff, touches = tr.make_diff(os.path.join(_root("pinned_wire"), "before"), os.path.join(_root("pinned_wire"), "naive_hybrid"))
    naive = tr.proposal(w.id, diff, touches, ["pqcrypto"])
    rep = qualify(lambda _n: RecordedPort([naive, naive]), [("pinned_wire", os.path.join(_root("pinned_wire"), "before"))],
                  str(tmp_path), SandboxRunner(backend="none"), Budgets(patch_attempts=2, test_attempts=1),
                  allow_unsandboxed=True)
    (f,) = rep["fixtures"]
    assert f["actual"] == "HOLD" and f["hold_reason"] == "budget" and f["correct"]


def _fake_run(verdict):
    return {"items": [{"verdict": verdict}]}


def test_scoring_rejects_wrong_ship_unmigrated_ship_and_touched_decoys(tmp_path):
    sbx = SandboxRunner(backend="none")
    # A SHIP on the fixture that must HOLD is wrong whatever the tree looks like.
    b = os.path.join(_root("pinned_wire"), "before")
    assert _score("pinned_wire", b, b, _fake_run("SHIP"), sbx, True)["correct"] is False
    # A SHIP whose tree is still classical fails the hidden acceptance tests.
    b = os.path.join(_root("webhook"), "before")
    row = _score("webhook", b, b, _fake_run("SHIP"), sbx, True)
    assert row["acceptance"]["passed"] is False and row["correct"] is False
    # A correct migration that also edits the decoy is a scope failure.
    tree = tmp_path / "tree"
    shutil.copytree(os.path.join(_root("decoy_hmac"), "after"), tree)
    api = tree / "billing" / "api.py"
    api.write_text(api.read_text().replace("hashlib.sha256", "hashlib.sha3_256"))
    row = _score("decoy_hmac", os.path.join(_root("decoy_hmac"), "before"), str(tree), _fake_run("SHIP"), sbx, True)
    assert row["changed_decoys"] == ["billing/api.py"] and row["correct"] is False
    # Unscored targets (plain --repo paths) carry no expectation.
    assert _score("repo", str(tmp_path), str(tmp_path), _fake_run("SHIP"), sbx, True)["correct"] is None
