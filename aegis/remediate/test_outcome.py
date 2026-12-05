"""Parse a pytest run into the facts a baseline HOLD needs: which tests failed, how many passed, and why."""
from __future__ import annotations
import re
from dataclasses import dataclass

from ..inference.scrub import scrub
from ..sandbox import SandboxResult

_ID_LINE = re.compile(r"^(FAILED|ERROR) (\S+)( - .*)?$", re.MULTILINE)
_SUMMARY = re.compile(r"^(?:=+ )?(\d+ [A-Za-z][\w ]*(?:, \d+ [A-Za-z][\w ]*)*) in [\d.]+s\b.*$", re.MULTILINE)
_PASSED = re.compile(r"(\d+) passed")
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
