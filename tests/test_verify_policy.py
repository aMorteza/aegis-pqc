"""Relying-party policy flags in the standalone verifier: checked over signed fields only."""
import importlib.util
import json
from pathlib import Path

import pytest

from test_verify_examples import EX, FP, _run

ROOT = Path(__file__).parent.parent
GOOD = EX / "good" / "aegis-run.json"  # 1.2 SHIP, 6/6 mutants killed, no equivalents, no base commit


def _verifier():
    spec = importlib.util.spec_from_file_location("aegis_verify", ROOT / "tools" / "aegis-verify.py")
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m


@pytest.mark.parametrize("args, check, passes", [
    (("--min-mutation-score", "1.0"), "policy_mutation_score", True),
    (("--min-mutants", "6"), "policy_min_mutants", True),
    (("--min-mutants", "7"), "policy_min_mutants", False),
    (("--max-equivalent", "0"), "policy_max_equivalent", True),
    (("--base-commit", "deadbee"), "policy_base_commit", False),  # the example has no base commit
])
def test_policy_flags_on_known_good(tmp_path, args, check, passes):
    code, checks, _ = _run(tmp_path, GOOD, "--trust", FP, *args)
    assert checks[check] is passes and (code == 0) is passes


@pytest.mark.parametrize("args", [("--min-mutation-score", "1.5"), ("--min-mutants", "x"), ("--min-mutation-score",)])
def test_bad_policy_values_are_usage_errors(tmp_path, args):
    code, _, _ = _run(tmp_path, GOOD, "--trust", FP, *args)
    assert code == 2


def test_mutation_score_and_policy_logic():
    v = _verifier()
    assert v.mutation_score({"killed": 5, "total_mutants": 6, "equivalent_mutants": ["m05"]}) == 1.0
    assert v.mutation_score({"killed": 4, "total_mutants": 5, "equivalent_mutants": []}) == 0.8
    for bad in (None, {}, {"killed": 3, "total_mutants": 2}, {"killed": 1, "total_mutants": 1, "equivalent_mutants": ["a"]},
                {"killed": "x", "total_mutants": 4}):
        assert v.mutation_score(bad) is None
    checks = {}
    b = {"mutation_gate": {"killed": 4, "total_mutants": 5, "equivalent_mutants": []},
         "subject": {"base": {"git_commit": "0123456789abcdef"}}}
    assert not v._policy(b, {"min_mutation_score": 0.9}, checks) and checks["policy_mutation_score"] is False
    checks = {}
    assert v._policy(b, {"min_mutation_score": 0.8, "base_commit": "0123456"}, checks)
    checks = {}
    assert not v._policy(b, {"base_commit": "01234"}, checks)  # too short to pin a commit
    checks = {}
    assert not v._policy({}, {"min_mutation_score": 0.0}, checks)  # inventory-only bundle: no gate


def test_policy_cannot_rescue_a_tampered_bundle(tmp_path):
    rec = json.loads(GOOD.read_text())
    rec["bundle"]["mutation_gate"]["killed"] = 6  # unchanged value, but now edit something signed
    rec["bundle"]["verdict"] = "SHIP (edited)"
    p = tmp_path / "t.json"; p.write_text(json.dumps(rec))
    code, checks, _ = _run(tmp_path, p, "--trust", FP, "--min-mutation-score", "1.0")
    assert code == 1 and checks["ml_dsa_65_signature_over_bundle"] is False
