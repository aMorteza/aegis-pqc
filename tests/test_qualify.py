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
