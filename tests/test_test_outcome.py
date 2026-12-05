import sys

from aegis.remediate.orchestrator import test_command as build_test_command
from aegis.remediate.test_outcome import TestOutcome, baseline_record, parse
from aegis.sandbox import SandboxResult


def res(stdout="", rc=1, stderr="", timed_out=False):
    return SandboxResult(rc, stdout, stderr, timed_out, True, "none")


STDOUT = """\
..F.F
=========================== short test summary info ============================
FAILED tests/test_a.py::test_one - assert 1 == 2
FAILED tests/test_a.py::test_two
ERROR tests/test_broken.py - ImportError: no module named x
2 failed, 5 passed, 1 error in 0.3s
"""


def test_parse_failed_and_error_lines():
    o = parse(res(STDOUT), True)
    assert o.failing == {"tests/test_a.py::test_one", "tests/test_a.py::test_two", "tests/test_broken.py"}
    assert o.collection_errors == {"tests/test_broken.py"}
    assert o.passed == 5 and o.returncode == 1 and not o.timed_out


def test_parse_ignores_reason_suffix():
    o = parse(res("FAILED t.py::a - AssertionError: x - y\n1 failed in 0.1s\n"), True)
    assert o.failing == {"t.py::a"} and o.passed == 0


def test_parse_summary_with_equals_and_non_pytest():
    assert parse(res("====== 3 passed in 1.20s ======\n", rc=0), True).passed == 3
    o = parse(res(STDOUT), False)
    assert o.failing == frozenset() and o.passed is None and o.collection_errors == frozenset()


def test_parse_no_summary_line():
    assert parse(res("FAILED t.py::a\n"), True).passed is None


def mk(ids, rc=1, timed_out=False):
    return TestOutcome(rc, timed_out, None, frozenset(ids), frozenset())


def test_summary_three_ids_then_ellipsis():
    assert mk("edcba").summary() == "5 failing: a, b, c, …"
    assert mk(["b", "a"]).summary() == "2 failing: a, b"


def test_summary_no_ids_uses_exit_code():
    assert mk([], rc=2).summary() == "exit 2"
    assert mk([], rc=1, timed_out=True).summary() == "exit 1, timed out"


def test_baseline_record_tail_scrubbed_and_capped():
    key = "AKIAABCDEFGHIJKLMNOP"
    r = res("x" * 9000 + " " + key + " " + "y" * 996, stderr="")
    rec = baseline_record(parse(r, True), r)
    assert len(rec["output_tail"]) <= 4000 and key not in rec["output_tail"] and "REDACTED" in rec["output_tail"]
    assert set(rec) == {"returncode", "timed_out", "passed", "failing", "failing_total", "collection_errors",
                        "output_tail"}


def test_baseline_record_caps_failing_list():
    ids = [f"t.py::t{i:04d}" for i in range(250)]
    r = res("".join(f"FAILED {i}\n" for i in ids))
    rec = baseline_record(parse(r, True), r)
    assert rec["failing_total"] == 250 and rec["failing"] == sorted(ids)[:200]


def test_test_command_pytest_flags(tmp_path):
    (tmp_path / "test_x.py").write_text("def test_x(): pass\n")
    assert build_test_command(str(tmp_path), "none") == [
        sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-rfE", "--continue-on-collection-errors"]
    assert build_test_command(str(tmp_path), "docker")[0] == "python"


def test_fully_listed_cross_checks_the_summary_counts():
    assert parse(res(STDOUT), True).fully_listed()  # 2 failed + 1 error, three lines
    assert not parse(res("FAILED t::a\n3 failed, 1 passed in 0.1s\n"), True).fully_listed()  # undercount
    assert not parse(res("FAILED t::a\n"), True).fully_listed()  # no summary line
    assert not parse(res("2 passed in 0.1s\n", rc=0), True).fully_listed()  # nothing failing
    # A test failing and then erroring in teardown prints two lines for one id: still fully listed.
    o = parse(res("FAILED t::a - x\nERROR t::a - y\n1 failed, 1 passed, 1 error in 0.1s\n"), True)
    assert o.fully_listed() and o.failing == {"t::a"}
    assert not parse(res(STDOUT), False).fully_listed()  # non-pytest output is never parsed
