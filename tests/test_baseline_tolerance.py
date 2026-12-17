"""Opt-in tolerance of tests that already fail before the patch (--max-baseline-failures, bundle format 1.4)."""
import hashlib
import json
import os
import shutil
from xml.sax.saxutils import quoteattr

import pytest

pytest.importorskip("jsonschema")

from aegis import scope as scopes
from aegis.attest import canonical_json
from aegis.inference.adapters import RecordedPort
from aegis.remediate import test_outcome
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


def junit(failing=(), passed=("t.py::ok",), errors=(), extra=""):
    """A pytest xunit1 report for node ids of the form <file.py>::<name> (or a bare file: collection error)."""
    def case(nid, child):
        path, _, name = nid.partition("::")
        mod = path[:-3].replace("/", ".")
        cls = mod if name else ""  # pytest names a collection error after its module, with an empty classname
        return (f'<testcase classname={quoteattr(cls)} name={quoteattr(name or mod)} file={quoteattr(path)}>'
                f'{child}</testcase>')
    cases = ([case(n, '<failure message="x"/>') for n in failing] + [case(n, '<error message="x"/>') for n in errors]
             + [case(n, "") for n in passed])
    return (f'<?xml version="1.0"?><testsuites><testsuite name="pytest" errors="{len(errors)}" '
            f'failures="{len(failing)}" skipped="0" tests="{len(cases)}">{"".join(cases)}{extra}</testsuite>'
            '</testsuites>')


class FakeSandbox:
    """Returns a fixed result; writes `report` where the command asks pytest for its JUnit XML."""
    backend = "none"

    def __init__(self, result, report=None):
        self.result, self.report = result, report

    def run(self, tree, cmd, deps=None, **kw):
        out = [a.split("=", 1)[1] for a in cmd if a.startswith("--junitxml=")]
        if out and self.report is not None:
            with open(os.path.join(tree, out[0]), "w") as f:
                f.write(self.report)
        return self.result


def res(stdout="", rc=1, timed_out=False, report=None):
    r = SandboxResult(rc, stdout, "", timed_out, True, "none")
    return test_outcome.with_junit(r, report) if report is not None else r


def _baseline_hold(tmp_path, stdout, rc=1, fixture="wrapper", report=None, timed_out=False, **kw):
    src = tmp_path / "src"
    shutil.copytree(os.path.join(FIX, fixture, "before"), src)
    o = Orchestrator(RecordedPort([]), FakeSandbox(res(stdout, rc, timed_out), report), Budgets(patch_attempts=1),
                     allow_unsandboxed=True, **kw)
    rec = o.run(str(src), str(tmp_path / "out"))
    assert not [f for f in os.listdir(tmp_path / "out" / "tree") if f.startswith(".aegis-junit-")]  # removed
    return rec


TWO = "FAILED t.py::b - x\nFAILED t.py::a\n2 failed, 10 passed in 0.2s\n"
TWO_XML = junit(["t.py::a", "t.py::b"], [f"t.py::p{i}" for i in range(10)])


# ---------------------------------------------------------------- baseline acceptance (HOLD paths, no model call)

def test_default_zero_holds_as_today(tmp_path):
    rec = _baseline_hold(tmp_path, TWO, report=TWO_XML)
    assert rec["items"][0]["verdict"] == "HOLD - existing tests fail before any change (2 failing: t.py::a, t.py::b)"
    assert rec["baseline"]["known_failures_tolerated"] is False and rec["baseline_tests_pass"] is False


def test_cap_exceeded_holds_with_reason(tmp_path):
    rec = _baseline_hold(tmp_path, TWO, report=TWO_XML, max_baseline_failures=1)
    assert rec["items"][0]["verdict"] == ("HOLD - existing tests fail before any change "
                                          "(2 failing, more than --max-baseline-failures 1)")
    assert rec["baseline"]["known_failures_tolerated"] is False


def test_no_test_passed_holds_even_with_cap(tmp_path):
    rec = _baseline_hold(tmp_path, "FAILED t.py::a\n1 failed in 0.2s\n", report=junit(["t.py::a"], ()),
                         max_baseline_failures=5)
    assert rec["items"][0]["verdict"] == "HOLD - existing tests fail before any change (no test passed)"


@pytest.mark.parametrize("stdout, report", [
    (TWO, None),  # no JUnit report
    (TWO, "<testsuites><testsuite"),  # invalid XML
    ("FAILED t.py::a\n3 failed, 10 passed in 0.2s\n", TWO_XML),  # summary disagrees with the report
    ("FAILED t.py::a\nFAILED t.py::b\n", TWO_XML),  # no summary line
    (TWO, TWO_XML.replace('failures="2"', 'failures="1"')),  # report's declared counts disagree with its cases
    (TWO, junit(["t.py::a", "t.py::a"], [f"t.py::p{i}" for i in range(10)])),  # duplicate test case
    (TWO, '<!DOCTYPE x [<!ENTITY a "b">]>' + TWO_XML),  # entities are never expanded
    (TWO, TWO_XML.replace('file="t.py"', 'file="other.py"', 1)),  # an id that does not map to its file
])
def test_unparsable_baseline_never_tolerated(tmp_path, stdout, report):
    rec = _baseline_hold(tmp_path, stdout, report=report, max_baseline_failures=5)
    v = rec["items"][0]["verdict"]
    assert v.startswith("HOLD - existing tests fail before any change (") and "more than" not in v
    assert "no test passed" not in v and rec["baseline"]["known_failures_tolerated"] is False


def test_timed_out_baseline_never_tolerated(tmp_path):
    rec = _baseline_hold(tmp_path, "FAILED t.py::a\n1 failed, 3 passed in 0.2s\n", timed_out=True,
                         report=junit(["t.py::a"], ["t.py::b", "t.py::c", "t.py::d"]), max_baseline_failures=5)
    assert rec["items"][0]["verdict"] == "HOLD - existing tests fail before any change (1 failing: t.py::a)"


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


# ---------------------------------------------------------------- the single judgment (structured results)

def _o():
    return Orchestrator(RecordedPort([]), FakeSandbox(None), allow_unsandboxed=True, max_baseline_failures=5)


K = frozenset({"t.py::known"})
ONLY_KNOWN = ("FAILED t.py::known\n1 failed, 1 passed in 0.1s\n", junit(["t.py::known"]))


def test_judge_with_no_known_failures_is_todays_passed():
    o = _o()
    for r in (res("", 0), res(*ONLY_KNOWN[:1], report=ONLY_KNOWN[1]), res("", 0, timed_out=True), res("", 2)):
        assert o._judge(r, frozenset()) is r.passed and o._judge(r, frozenset(), unparsable=True) is r.passed


def test_mutant_breaking_only_known_failure_survives():
    # A mutant whose run fails only the tests that already failed is not killed: the suite did not notice it.
    assert _o()._judge(res(ONLY_KNOWN[0], report=ONLY_KNOWN[1]), K, unparsable=True) is True


def test_mutant_breaking_other_test_killed():
    r = res("FAILED t.py::known\nFAILED t.py::other\n2 failed, 1 passed in 0.1s\n",
            report=junit(["t.py::known", "t.py::other"]))
    assert _o()._judge(r, K, unparsable=True) is False


def test_mutant_with_unparsable_result_survives():
    o = _o()
    for r in (res(ONLY_KNOWN[0]), res("FAILED t.py::known\n", report=ONLY_KNOWN[1]), res(ONLY_KNOWN[0], report="<x")):
        assert o._judge(r, K, unparsable=True) is True  # counted as survived: never a kill the gate cannot read
        assert o._judge(r, K) is False  # and never acceptable for the patched tree or the new tests


def test_patched_run_new_failure_rejected():
    o = _o()
    assert o._judge(res("FAILED t.py::other\n1 failed, 1 passed in 0.1s\n", report=junit(["t.py::other"])), K) is False
    assert o._judge(res(ONLY_KNOWN[0], rc=2, report=ONLY_KNOWN[1]), K) is False  # not a test failure
    assert o._judge(res(ONLY_KNOWN[0], timed_out=True, report=ONLY_KNOWN[1]), K) is False
    assert o._judge(res("1 passed in 0.1s\n", report=junit()), K) is False  # rc 1 with nothing failing
    assert o._judge(res(ONLY_KNOWN[0], report=ONLY_KNOWN[1]), K) is True


def test_differential_must_fail_on_its_own_ids():
    o, new = _o(), ["tests/test_pqc.py"]
    assert o._detects(res(ONLY_KNOWN[0], report=ONLY_KNOWN[1]), K, new) is False  # only known: detects nothing
    own = res("2 failed, 1 passed in 0.1s\n", report=junit(["t.py::known", "tests/test_pqc.py::test_hybrid"]))
    assert o._detects(own, K, new) is True
    collect = res("1 failed, 1 passed, 1 error in 0.1s\n", report=junit(["t.py::known"], errors=["tests/test_pqc.py"]))
    assert o._detects(collect, K, new) is True  # the new file does not even import on the classical code
    other = res("2 failed, 1 passed in 0.1s\n", report=junit(["t.py::known", "tests/test_pqc_extra.py::t"]))
    assert o._detects(other, K, new) is False  # a prefix of the file name is not the file
    stdout_only = res("FAILED t.py::known\nFAILED tests/test_pqc.py::t\n2 failed, 1 passed in 0.1s\n")
    assert o._detects(stdout_only, K, new) is False  # no report: stdout is never trusted to detect
    # Without known failures the rule is today's: any failing run detects.
    assert o._detects(res("", 2), frozenset(), new) is True and o._detects(res("", 0), frozenset(), new) is False


# ---------------------------------------------------------------- the reviewer's probe, real pytest

PROBE = '''import pytest


def test_ok():
    pass


def test_known():
    assert False


@pytest.mark.parametrize("v", ["a b"])
def test_other(v):
    print("FAILED test_x.py::test_known")
    assert False
'''
TEARDOWN = '''import pytest


@pytest.fixture
def bad():
    yield
    raise RuntimeError("teardown")


def test_ok():
    pass


def test_known(bad):
    assert False
'''


def _real_run(tmp_path, source, cap=5):
    tree = tmp_path / "probe"
    tree.mkdir()
    (tree / "test_x.py").write_text(source)
    o = Orchestrator(RecordedPort([]), SandboxRunner(backend="none"), allow_unsandboxed=True,
                     max_baseline_failures=cap)
    from aegis.remediate.orchestrator import test_command
    r = o._run_tests(str(tree), test_command(str(tree), "none"))
    assert os.listdir(tree) == ["test_x.py"] or set(os.listdir(tree)) == {"test_x.py", "__pycache__"}
    return o, r


def test_probe_printed_failed_line_and_spaced_id_are_not_hidden(tmp_path):
    o, r = _real_run(tmp_path, PROBE)
    assert r.returncode == 1 and "2 failed, 1 passed" in r.stdout
    assert test_outcome.parse(r, True).failing == {"test_x.py::test_known"}  # stdout alone is fooled
    known = frozenset({"test_x.py::test_known"})
    assert o._judge(r, known) is False  # the patched tree fails a test outside the known set
    assert o._judge(r, known, unparsable=True) is False  # a mutant producing this run is killed
    got, why = o._accept_baseline(r, test_outcome.parse(r, True), True)
    assert got == {"test_x.py::test_known", "test_x.py::test_other[a b]"} and why == ""  # real ids, spaces intact
    o1 = Orchestrator(RecordedPort([]), SandboxRunner(backend="none"), allow_unsandboxed=True, max_baseline_failures=1)
    assert o1._accept_baseline(r, test_outcome.parse(r, True), True)[1] == (
        "existing tests fail before any change (2 failing, more than --max-baseline-failures 1)")


def test_probe_teardown_error_is_unparsable(tmp_path):
    o, r = _real_run(tmp_path, TEARDOWN)
    assert r.returncode == 1 and test_outcome.structured(r) is None  # pytest writes a duplicate test case
    known = frozenset({"test_x.py::test_known"})
    assert o._accept_baseline(r, test_outcome.parse(r, True), True)[0] == frozenset()  # strict HOLD
    assert o._judge(r, known) is False and o._judge(r, known, unparsable=True) is True  # mutant: survived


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
    assert b["bundle_version"] == "1.5" and b["rollout"] is not None
    assert b["baseline_failures"] == {"count": 2, "tests": list(KNOWN),
                                      "sha3": hashlib.sha3_256(canonical_json(list(KNOWN))).hexdigest()}
    # Only the signed id list ships: never the baseline record, its output tail or any test output.
    (name,) = os.listdir(out / "tree" / ".aegis" / "attestations")
    shipped = (out / "tree" / ".aegis" / "attestations" / name).read_text()
    for text in (json.dumps(b), shipped):
        assert SENTINEL not in text and "output_tail" not in text and "assert 1 == 2" not in text
    assert set(json.loads(shipped)) & {"baseline", "baseline_tests_pass"} == set()  # (inventory.baseline is the scanner's)
    assert {k for k in b if k.startswith("baseline")} == {"baseline_failures"}
    note = ("tolerated 2 test(s) already failing before the patch (bundle format 1.4; "
            "verifiers need --max-baseline-failures 2)")
    assert it["baseline_tolerated"] == 2 and note in it["pr"]["summary"]


def test_clean_run_has_no_tolerated_note(tmp_path):
    rec, _ = _run_webhook(tmp_path, 0)
    assert rec["items"][0]["baseline_tolerated"] == 0


def test_console_says_when_failures_were_tolerated(monkeypatch, tmp_path, capsys):
    from aegis import cli
    import aegis.remediate.orchestrator as orch
    item = {"id": "wi-1", "policy": "p", "directory": "", "attempts": 1, "verdict": "SHIP", "baseline_tolerated": 2}
    monkeypatch.setattr(orch.Orchestrator, "__init__", lambda self, *a, **kw: None)
    monkeypatch.setattr(orch.Orchestrator, "run", lambda self, repo, out: {"items": [item, {**item, "id": "wi-2",
                                                                                         "baseline_tolerated": 0}]})
    cli.remediate_cmd([str(tmp_path), "--out", str(tmp_path / "o"), "--answers", str(tmp_path)])
    out = capsys.readouterr().out
    assert out.count("tolerated 2 test(s) already failing before the patch (bundle format 1.4; "
                     "verifiers need --max-baseline-failures 2)") == 1


class _Recorder(FakeSandbox):
    def __init__(self, *a):
        super().__init__(*a); self.cmds = []

    def run(self, tree, cmd, deps=None):
        self.cmds.append(list(cmd)); return super().run(tree, cmd, deps)


@pytest.mark.parametrize("cap,expect", [(0, False), (3, True)])
def test_junit_args_only_when_tolerating(tmp_path, cap, expect):
    sb = _Recorder(res("1 passed in 0.1s\n", 0), None)
    o = Orchestrator(RecordedPort([]), sb, allow_unsandboxed=True, max_baseline_failures=cap)
    tree = tmp_path / "t"; tree.mkdir()
    cmd = ["python", "-m", "pytest", "-q"]
    o._run_tests(str(tree), cmd)
    (argv,) = sb.cmds
    assert any(a.startswith("--junitxml=") for a in argv) is expect
    if not expect:
        assert argv == cmd
    assert os.listdir(tree) == []


def test_tree_hash_covers_junit_named_root_file(tmp_path):
    from aegis.remediate.orchestrator import tree_sha3
    a, b = tmp_path / "a", tmp_path / "b"
    for d in (a, b):
        d.mkdir(); (d / "x.py").write_text("1")
    (b / ".aegis-junit-x").write_text("payload")
    assert tree_sha3(str(a)) != tree_sha3(str(b))


def test_known_failures_hold_by_default_end_to_end(tmp_path):
    rec, _ = _run_webhook(tmp_path, 0)
    assert rec["items"][0]["verdict"] == ("HOLD - existing tests fail before any change (2 failing: "
                                          f"{KNOWN[0]}, {KNOWN[1]})")


def test_clean_baseline_with_cap_stays_1_5_without_list(tmp_path):
    src = tmp_path / "src"
    shutil.copytree(os.path.join(FIX, "webhook", "before"), src)
    o = Orchestrator(RecordedPort(reference_script("webhook"), model="reference"), SandboxRunner(backend="none"),
                     Budgets(patch_attempts=2, test_attempts=1), allow_unsandboxed=True,
                     scope=scopes.load(scopes.QUALIFICATION_SCOPE), max_baseline_failures=5)
    rec = o.run(str(src), str(tmp_path / "out"))
    b = rec["items"][0]["bundle"]
    assert b["verdict"] == "SHIP" and b["bundle_version"] == "1.5" and "baseline_failures" not in b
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
