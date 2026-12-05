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


# ---- structured results: pytest's JUnit XML report (the only input to tolerance decisions)
import subprocess

from aegis.remediate.test_outcome import JUNIT_PREFIX, junit_args, structured, take_junit, with_junit

REAL = '''import pytest


def test_ok():
    pass


@pytest.mark.parametrize("v", ["a b", "c.d"])
def test_p(v):
    assert v == "c.d"


class TestC:
    class TestInner:
        def test_m(self):
            assert False


@pytest.mark.xfail
def test_xpass():
    pass


@pytest.mark.skip
def test_skip():
    pass
'''


def _real(tmp_path):
    (tmp_path / "pkg.dir").mkdir()
    (tmp_path / "pkg.dir" / "test_real.py").write_text(REAL)
    (tmp_path / "test_broken.py").write_text("import not_a_module_anywhere\n")
    name = JUNIT_PREFIX + "0123456789abcdef.xml"
    cmd = build_test_command(str(tmp_path), "none") + junit_args(name)
    p = subprocess.run(cmd, cwd=tmp_path, capture_output=True, text=True, timeout=120)
    r = res(p.stdout, p.returncode, p.stderr)
    return with_junit(r, take_junit(str(tmp_path), name)), name


def test_structured_reads_exact_node_ids_from_real_pytest(tmp_path):
    r, name = _real(tmp_path)
    assert not (tmp_path / name).exists()  # read and removed
    s = structured(r)
    assert s is not None, r.stdout
    assert s.failing == {"pkg.dir/test_real.py::test_p[a b]", "pkg.dir/test_real.py::TestC::TestInner::test_m",
                         "test_broken.py"}
    assert s.passed == 3  # test_ok, test_p[c.d], and the xpass


def test_structured_needs_report_and_summary():
    good = '<testsuite failures="1" errors="0"><testcase classname="t" name="a" file="t.py"><failure/></testcase></testsuite>'
    assert structured(with_junit(res("1 failed in 0.1s\n"), good)).failing == {"t.py::a"}
    assert structured(res("1 failed in 0.1s\n")) is None  # no report attribute at all
    assert structured(with_junit(res("1 failed in 0.1s\n"), None)) is None
    assert structured(with_junit(res("FAILED t.py::a\n"), good)) is None  # no summary line
    assert structured(with_junit(res("2 failed in 0.1s\n"), good)) is None  # counts disagree
    assert structured(with_junit(res("1 failed in 0.1s\n"), good.replace('file="t.py"', ''))) is None  # no file


def test_take_junit_refuses_a_symlink(tmp_path):
    (tmp_path / "real.xml").write_text("<testsuite/>")
    (tmp_path / "link.xml").symlink_to(tmp_path / "real.xml")
    assert take_junit(str(tmp_path), "link.xml") is None and not (tmp_path / "link.xml").exists()
    assert take_junit(str(tmp_path), "missing.xml") is None
