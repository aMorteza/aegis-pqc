"""Relying-party policy flags in the standalone verifier: checked over signed fields only."""
import importlib.util
import json
from pathlib import Path

import pytest

from test_verify_examples import EX, FP, _run

ROOT = Path(__file__).parent.parent
GOOD = EX / "good" / "aegis-run.json"  # 1.3 SHIP, all mutants killed, no equivalents, no base commit
_gate = json.loads(GOOD.read_text())["bundle"]["mutation_gate"]
N = int(_gate["total_mutants"]) - len(_gate.get("equivalent_mutants") or [])  # judged mutants in the example


def _verifier():
    spec = importlib.util.spec_from_file_location("aegis_verify", ROOT / "tools" / "aegis-verify.py")
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m


@pytest.mark.parametrize("args, check, passes", [
    (("--min-mutation-score", "1.0"), "policy_mutation_score", True),
    (("--min-mutants", str(N)), "policy_min_mutants", True),
    (("--min-mutants", str(N + 1)), "policy_min_mutants", False),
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


def _rollout_bundle(version, rollout):
    b = {"bundle_version": version}
    if rollout is not None:
        b["rollout"] = rollout
    return b


@pytest.mark.parametrize("record", ["staged", "cutover", None])
@pytest.mark.parametrize("flag", ["staged", "cutover", "any"])
def test_require_rollout(record, flag):
    v = _verifier()
    b = _rollout_bundle("1.3", {"strategy": record} if record else None)
    checks = {}
    ok = v._policy(b, {"require_rollout": flag}, checks)
    expected = record is not None and flag in (record, "any")
    assert checks["policy_rollout"] is expected and ok is expected


@pytest.mark.parametrize("rollout", [{}, {"strategy": "canary"}, {"strategy": None}, {"strategy": ["staged"]}])
def test_require_rollout_any_needs_a_known_strategy(rollout):
    checks = {}
    assert not _verifier()._policy(_rollout_bundle("1.3", rollout), {"require_rollout": "any"}, checks)
    assert checks == {"policy_rollout": False}


def test_require_rollout_older_bundle_fails_only_that_check():
    v = _verifier()
    checks = {}
    assert not v._policy(_rollout_bundle("1.2", None), {"require_rollout": "any"}, checks)
    assert checks == {"policy_rollout": False}
    checks = {}
    assert not v._policy(_rollout_bundle("1.2", {"strategy": "staged"}), {"require_rollout": "staged"}, checks)


def test_rollout_not_evaluated_without_flag():
    checks = {}
    assert _verifier()._policy(_rollout_bundle("1.2", None), {}, checks) and checks == {}


@pytest.mark.parametrize("flag, passes", [("cutover", True), ("any", True), ("staged", False)])
def test_require_rollout_cli(tmp_path, flag, passes):  # the example bundle records cutover
    code, checks, _ = _run(tmp_path, GOOD, "--trust", FP, "--require-rollout", flag)
    assert checks["policy_rollout"] is passes and (code == 0) is passes


@pytest.mark.parametrize("args", [("--require-rollout", "bogus"), ("--require-rollout",)])
def test_bad_rollout_values_are_usage_errors(tmp_path, args):
    code, _, _ = _run(tmp_path, GOOD, "--trust", FP, *args)
    assert code == 2


def test_12_bundle_still_verifies_without_flag(tmp_path):
    # no flag: no policy_rollout check appears, the signed example verifies as before
    code, checks, _ = _run(tmp_path, GOOD, "--trust", FP)
    assert code == 0 and "policy_rollout" not in checks
    v = _verifier()
    assert "1.2" in v.KNOWN_VERSIONS and "1.3" in v.KNOWN_VERSIONS
