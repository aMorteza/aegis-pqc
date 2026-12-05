"""Parse a pytest run into the facts a baseline HOLD needs: which tests failed, how many passed, and why.

Two readings. `parse` reads stdout and is for people only (the HOLD reason, the run record): stdout can carry any
text a test prints. Every decision that tolerates a known failure reads `structured` instead: pytest's own JUnit XML
report, written to a per-run random file, cross-checked against the summary line. Anything that does not add up
reads as unparsable (None), and unparsable is never tolerated.
"""
from __future__ import annotations
import os
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, fields

from ..inference.scrub import scrub
from ..sandbox import SandboxResult

_ID_LINE = re.compile(r"^(FAILED|ERROR) (\S+)( - .*)?$", re.MULTILINE)
_SUMMARY = re.compile(r"^(?:=+ )?(\d+ [A-Za-z][\w ]*(?:, \d+ [A-Za-z][\w ]*)*) in [\d.]+s\b.*$", re.MULTILINE)
_PASSED = re.compile(r"(\d+) passed")
_COUNT = re.compile(r"\b(\d+) (failed|passed|xpassed|errors?)\b")
JUNIT_PREFIX = ".aegis-junit-"  # per-run report file at the tree root, removed right after the run
JUNIT_MAX_BYTES = 64 * 1024 * 1024
TAIL_CHARS = 4000
MAX_IDS = 200


@dataclass(frozen=True)
class TestOutcome:
    __test__ = False  # not a pytest test class
    returncode: int
    timed_out: bool
    passed: int | None
    failing: frozenset[str]
    collection_errors: frozenset[str]

    def summary(self) -> str:
        """The HOLD-reason parenthetical: first three sorted failing ids, or the exit code when there are none."""
        if not self.failing:
            return f"exit {self.returncode}" + (", timed out" if self.timed_out else "")
        ids = sorted(self.failing)
        return f"{len(ids)} failing: " + ", ".join(ids[:3]) + (", …" if len(ids) > 3 else "")


def parse(result: SandboxResult, is_pytest: bool) -> TestOutcome:
    failing: set[str] = set()
    errors: set[str] = set()
    passed = None
    if is_pytest:
        out = result.stdout or ""
        for kind, ident, _ in _ID_LINE.findall(out):
            failing.add(ident)
            if kind == "ERROR" and "::" not in ident:
                errors.add(ident)
        sums = _SUMMARY.findall(out)
        if sums:
            m = _PASSED.search(sums[-1])
            passed = int(m.group(1)) if m else 0
    return TestOutcome(result.returncode, result.timed_out, passed, frozenset(failing), frozenset(errors))


def baseline_record(outcome: TestOutcome, result: SandboxResult) -> dict:
    tail, _ = scrub((result.stdout or "") + (result.stderr or ""))  # scrub first: a cut must not leave half a secret
    return {"returncode": outcome.returncode, "timed_out": outcome.timed_out, "passed": outcome.passed,
            "failing": sorted(outcome.failing)[:MAX_IDS], "failing_total": len(outcome.failing),
            "collection_errors": sorted(outcome.collection_errors), "output_tail": tail[-TAIL_CHARS:]}


# ---------------------------------------------------------------- structured results (JUnit XML)

@dataclass(frozen=True)
class PytestRun(SandboxResult):
    """A sandbox result plus the text of the JUnit XML report pytest wrote for that run (None when missing)."""
    junit: str | None = None


def junit_args(name: str) -> list[str]:
    # xunit1 adds each test case's `file`, which gives back the exact pytest node id (spaces included).
    return ["-o", "junit_family=xunit1", f"--junitxml={name}"]


def take_junit(tree: str, name: str) -> str | None:
    """Read and delete the run's report file. Missing, oversized or unreadable reads as None."""
    p = os.path.join(tree, name)
    try:
        if os.path.islink(p) or not os.path.isfile(p) or os.path.getsize(p) > JUNIT_MAX_BYTES:
            return None
        with open(p, encoding="utf-8") as f:
            return f.read()
    except (OSError, UnicodeDecodeError):
        return None
    finally:
        try:
            os.remove(p)
        except OSError:
            pass


def with_junit(result: SandboxResult, junit: str | None) -> PytestRun:
    return PytestRun(**{f.name: getattr(result, f.name) for f in fields(SandboxResult)}, junit=junit)


@dataclass(frozen=True)
class Structured:
    failing: frozenset[str]  # node ids of test cases with a <failure> or <error>
    passed: int


def _node_id(case) -> str | None:
    path, cls, name = case.get("file"), case.get("classname"), case.get("name")
    if not path or cls is None or not name:
        return None
    if cls == "":
        return path  # a collection error: the file itself
    if not path.endswith(".py"):
        return None
    mod = path[:-3].replace("/", ".")
    if cls == mod:
        parts = []
    elif cls.startswith(mod + "."):
        parts = cls[len(mod) + 1:].split(".")
    else:
        return None
    return "::".join([path, *parts, name])


def _summary_counts(stdout: str) -> dict | None:
    sums = _SUMMARY.findall(stdout or "")
    if not sums:
        return None
    counts = {"failed": 0, "passed": 0, "xpassed": 0, "errors": 0}
    for n, word in _COUNT.findall(sums[-1]):
        counts["errors" if word.startswith("error") else word] += int(n)
    return counts


def structured(result: SandboxResult) -> Structured | None:
    """Failing node ids and the passed count from the run's JUnit XML, or None when they cannot be trusted: no
    report, invalid XML, a DOCTYPE, a test case without a mappable id, a duplicate test case (pytest writes a second
    entry when a test also errors in teardown), or counts that disagree with the stdout summary line."""
    xml = getattr(result, "junit", None)
    if not xml or "<!DOCTYPE" in xml or "<!ENTITY" in xml:
        return None
    summary = _summary_counts(result.stdout)
    if summary is None:
        return None
    try:
        root = ET.fromstring(xml)
        suites = [root] if root.tag == "testsuite" else list(root.iter("testsuite"))
        declared = (sum(int(s.get("failures")) for s in suites), sum(int(s.get("errors")) for s in suites))
    except (ET.ParseError, TypeError, ValueError):
        return None
    if not suites:
        return None
    seen, failing, nfail, nerr, npass = set(), set(), 0, 0, 0
    for case in root.iter("testcase"):
        nid = _node_id(case)
        if nid is None or nid in seen:
            return None
        seen.add(nid)
        tags = {child.tag for child in case}
        nfail += "failure" in tags
        nerr += "error" in tags
        if tags & {"failure", "error"}:
            failing.add(nid)
        elif "skipped" not in tags:
            npass += 1
    if (nfail, nerr) != declared or (nfail, nerr) != (summary["failed"], summary["errors"]) \
            or npass != summary["passed"] + summary["xpassed"]:
        return None
    return Structured(frozenset(failing), npass)
