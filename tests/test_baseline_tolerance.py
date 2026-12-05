"""Opt-in tolerance of tests that already fail before the patch (--max-baseline-failures, bundle format 1.4)."""
import hashlib
import json
import os
import shutil

import pytest

pytest.importorskip("jsonschema")

from aegis import scope as scopes
from aegis.attest import canonical_json
from aegis.inference.adapters import RecordedPort
from aegis.remediate.orchestrator import Budgets, Orchestrator
from aegis.sandbox import SandboxResult, SandboxRunner

from _qualify_helpers import reference_script  # noqa: E402
from test_remediate import FIX  # noqa: E402

SENTINEL = "AEGIS-SENTINEL-7f3c9e"
KNOWN = ("tests/test_known_broken.py::test_known_broken_one", "tests/test_known_broken.py::test_known_broken_two")
KNOWN_TESTS = f'''
def test_known_broken_one():
    print("{SENTINEL}")
    assert False, "{SENTINEL}"


def test_known_broken_two():
    assert 1 == 2
'''


class FakeSandbox:
    backend = "none"

    def __init__(self, result):
        self.result = result

    def run(self, tree, cmd, deps=None, **kw):
        return self.result


def res(stdout="", rc=1, timed_out=False):
    return SandboxResult(rc, stdout, "", timed_out, True, "none")


def _baseline_hold(tmp_path, stdout, rc=1, fixture="wrapper", **kw):
    src = tmp_path / "src"
    shutil.copytree(os.path.join(FIX, fixture, "before"), src)
    o = Orchestrator(RecordedPort([]), FakeSandbox(res(stdout, rc)), Budgets(patch_attempts=1), allow_unsandboxed=True,
                     **kw)
    return o.run(str(src), str(tmp_path / "out"))


TWO_FAILED = "FAILED t::b - x\nFAILED t::a\n2 failed, 10 passed in 0.2s\n"


# ---------------------------------------------------------------- baseline acceptance (HOLD paths, no model call)

def test_default_zero_holds_as_today(tmp_path):
    rec = _baseline_hold(tmp_path, TWO_FAILED)
    assert rec["items"][0]["verdict"] == "HOLD - existing tests fail before any change (2 failing: t::a, t::b)"
    assert rec["baseline"]["known_failures_tolerated"] is False and rec["baseline_tests_pass"] is False


def test_cap_exceeded_holds_with_reason(tmp_path):
    rec = _baseline_hold(tmp_path, TWO_FAILED, max_baseline_failures=1)
    assert rec["items"][0]["verdict"] == ("HOLD - existing tests fail before any change "
                                          "(2 failing, more than --max-baseline-failures 1)")
    assert rec["baseline"]["known_failures_tolerated"] is False


def test_no_test_passed_holds_even_with_cap(tmp_path):
    rec = _baseline_hold(tmp_path, "FAILED t::a\n1 failed in 0.2s\n", max_baseline_failures=5)
    assert rec["items"][0]["verdict"] == "HOLD - existing tests fail before any change (no test passed)"


@pytest.mark.parametrize("stdout", [
    "FAILED t::a\n3 failed, 10 passed in 0.2s\n",  # the summary counts failures the short summary does not list
    "FAILED t::a\nFAILED t::b\n",  # no summary line at all
    "FAILED t::a\n1 failed, 10 passed, 1 error in 0.2s\n",  # an unlisted error
])
def test_undercounted_baseline_never_tolerated(tmp_path, stdout):
    rec = _baseline_hold(tmp_path, stdout, max_baseline_failures=5)
    assert rec["items"][0]["verdict"].startswith("HOLD - existing tests fail before any change (")
    assert "more than" not in rec["items"][0]["verdict"] and "no test passed" not in rec["items"][0]["verdict"]
    assert rec["baseline"]["known_failures_tolerated"] is False


def test_timed_out_baseline_never_tolerated(tmp_path):
    src = tmp_path / "src"
    shutil.copytree(os.path.join(FIX, "wrapper", "before"), src)
    sb = FakeSandbox(res("FAILED t::a\n1 failed, 3 passed in 0.2s\n", rc=1, timed_out=True))
    rec = Orchestrator(RecordedPort([]), sb, allow_unsandboxed=True, max_baseline_failures=5).run(
        str(src), str(tmp_path / "out"))
    assert rec["items"][0]["verdict"] == "HOLD - existing tests fail before any change (1 failing: t::a)"


def test_go_rust_never_tolerate(tmp_path):
    out = "--- FAIL: TestX (0.00s)\nFAIL\nFAIL\texample.com/token\t0.01s\n"
    rec = _baseline_hold(tmp_path, out, fixture="go_token", max_baseline_failures=5, resolve_deps=False,
                         scope=scopes.load(scopes.QUALIFICATION_SCOPE))
    assert rec["test_command"][0] == "go"
    assert rec["items"][0]["verdict"] == "HOLD - existing tests fail before any change (exit 1)"
    assert rec["baseline"]["known_failures_tolerated"] is False


@pytest.mark.parametrize("cap", [-1, True, 1.5, "2"])
def test_cap_must_be_a_non_negative_int(cap):
    with pytest.raises(ValueError):
        Orchestrator(RecordedPort([]), FakeSandbox(None), max_baseline_failures=cap)


# ---------------------------------------------------------------- the single judgment

def _o():
    return Orchestrator(RecordedPort([]), FakeSandbox(None), allow_unsandboxed=True, max_baseline_failures=5)


K = frozenset({"t::known"})


def test_judge_with_no_known_failures_is_todays_passed():
    o = _o()
    for r in (res("", 0), res("FAILED t::known\n1 failed, 2 passed in 0.1s\n", 1), res("", 0, timed_out=True), res("", 2)):
        assert o._judge(r, frozenset()) is r.passed


def test_mutant_breaking_only_known_failure_survives():
    # A mutant whose run fails only the tests that already failed is not killed: the suite did not notice it.
    assert _o()._judge(res("FAILED t::known\n1 failed, 9 passed in 0.1s\n"), K) is True


def test_mutant_breaking_other_test_killed():
    assert _o()._judge(res("FAILED t::known\nFAILED t::other\n2 failed, 8 passed in 0.1s\n"), K) is False


def test_patched_run_new_failure_rejected():
    o = _o()
    assert o._judge(res("FAILED t::other\n1 failed, 9 passed in 0.1s\n"), K) is False
    assert o._judge(res("FAILED t::known\n2 failed, 8 passed in 0.1s\n"), K) is False  # an unlisted failure
    assert o._judge(res("FAILED t::known\n"), K) is False  # no summary line
    assert o._judge(res("FAILED t::known\n1 failed, 9 passed in 0.1s\n", rc=2), K) is False  # not a test failure
    assert o._judge(res("FAILED t::known\n1 failed, 9 passed in 0.1s\n", timed_out=True), K) is False
    assert o._judge(res("1 failed, 9 passed in 0.1s\n"), K) is False  # nothing listed


def test_differential_must_fail_on_its_own_ids():
    o, new = _o(), ["tests/test_pqc.py"]
    only_known = res("FAILED t::known\n1 failed, 9 passed in 0.1s\n")
    assert o._detects(only_known, K, new) is False  # failing only the known tests detects nothing
    own = res("FAILED t::known\nFAILED tests/test_pqc.py::test_hybrid\n2 failed, 8 passed in 0.1s\n")
    assert o._detects(own, K, new) is True
    collect = res("FAILED t::known\nERROR tests/test_pqc.py - ImportError\n1 failed, 8 passed, 1 error in 0.1s\n")
    assert o._detects(collect, K, new) is True  # the new file does not even import on the classical code
    other = res("FAILED t::known\nFAILED tests/test_pqc_extra.py::t\n2 failed in 0.1s\n")
    assert o._detects(other, K, new) is False  # a prefix of the file name is not the file
    # Without known failures the rule is today's: any failing run detects.
    assert o._detects(res("", 2), frozenset(), new) is True and o._detects(res("", 0), frozenset(), new) is False


# ---------------------------------------------------------------- end to end, real pytest, signed 1.4

def _run_webhook(tmp_path, cap):
    src = tmp_path / "src"
    shutil.copytree(os.path.join(FIX, "webhook", "before"), src)
    (src / "tests" / "test_known_broken.py").write_text(KNOWN_TESTS)
    o = Orchestrator(RecordedPort(reference_script("webhook"), model="reference"), SandboxRunner(backend="none"),
                     Budgets(patch_attempts=2, test_attempts=1), allow_unsandboxed=True,
                     scope=scopes.load(scopes.QUALIFICATION_SCOPE), max_baseline_failures=cap)
    out = tmp_path / "out"
    return o.run(str(src), str(out)), out


def test_cap_allows_and_signs_list(tmp_path):
    rec, out = _run_webhook(tmp_path, 5)
    (it,) = rec["items"]
    assert it["verdict"] == "SHIP", it["transitions"][-3:]
    assert rec["baseline"]["known_failures_tolerated"] is True and rec["baseline"]["failing"] == list(KNOWN)
    b = it["bundle"]
    assert b["bundle_version"] == "1.4" and b["rollout"] is not None
    assert b["baseline_failures"] == {"count": 2, "tests": list(KNOWN),
                                      "sha3": hashlib.sha3_256(canonical_json(list(KNOWN))).hexdigest()}
    # Only the signed id list ships: never the baseline record, its output tail or any test output.
    (name,) = os.listdir(out / "tree" / ".aegis" / "attestations")
    shipped = (out / "tree" / ".aegis" / "attestations" / name).read_text()
    for text in (json.dumps(b), shipped):
        assert SENTINEL not in text and "output_tail" not in text and "assert 1 == 2" not in text
    assert set(json.loads(shipped)) & {"baseline", "baseline_tests_pass"} == set()  # (inventory.baseline is the scanner's)
    assert {k for k in b if k.startswith("baseline")} == {"baseline_failures"}


def test_known_failures_hold_by_default_end_to_end(tmp_path):
    rec, _ = _run_webhook(tmp_path, 0)
    assert rec["items"][0]["verdict"] == ("HOLD - existing tests fail before any change (2 failing: "
                                          f"{KNOWN[0]}, {KNOWN[1]})")


def test_clean_baseline_with_cap_stays_1_3(tmp_path):
    src = tmp_path / "src"
    shutil.copytree(os.path.join(FIX, "webhook", "before"), src)
    o = Orchestrator(RecordedPort(reference_script("webhook"), model="reference"), SandboxRunner(backend="none"),
                     Budgets(patch_attempts=2, test_attempts=1), allow_unsandboxed=True,
                     scope=scopes.load(scopes.QUALIFICATION_SCOPE), max_baseline_failures=5)
    rec = o.run(str(src), str(tmp_path / "out"))
    b = rec["items"][0]["bundle"]
    assert b["verdict"] == "SHIP" and b["bundle_version"] == "1.3" and "baseline_failures" not in b
    assert rec["baseline"]["known_failures_tolerated"] is False


# ---------------------------------------------------------------- CLI

class _Stop(Exception):
    pass


@pytest.mark.parametrize("cmd", ["remediate_cmd", "qualify_cmd"])
@pytest.mark.parametrize("value", ["-1", "x"])
def test_cli_rejects_a_bad_cap(cmd, value, tmp_path):
    from aegis import cli
    argv = ([str(tmp_path)] if cmd == "remediate_cmd" else []) + ["--out", str(tmp_path / "o"),
                                                                   "--max-baseline-failures", value]
    with pytest.raises(SystemExit) as e:
        getattr(cli, cmd)(argv)
    assert e.value.code == 2


def test_cli_passes_the_cap_through(monkeypatch, tmp_path):
    from aegis import cli
    import aegis.qualify
    import aegis.remediate.orchestrator as orch
    seen = {}

    def capture(*a, **kw):
        seen.update(kw); raise _Stop

    monkeypatch.setattr(orch.Orchestrator, "__init__", capture)
    with pytest.raises(_Stop):
        cli.remediate_cmd([str(tmp_path), "--out", str(tmp_path / "o"), "--answers", str(tmp_path),
                           "--max-baseline-failures", "3"])
    assert seen.pop("max_baseline_failures") == 3
    monkeypatch.setattr(aegis.qualify, "qualify", capture)
    with pytest.raises(_Stop):
        cli.qualify_cmd(["--repo", str(tmp_path), "--out", str(tmp_path / "o"), "--answers", str(tmp_path)])
    assert seen.pop("max_baseline_failures") == 0
