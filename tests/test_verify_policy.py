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


# ---- format 1.4: tests already failing before the patch (opt-in on both sides)
GOOD_14 = EX / "good" / "baseline-failures-1.4.json"  # 1.4 SHIP with one tolerated baseline failure, own signer
FP14 = (EX / "good" / "baseline-failures-1.4.trusted-signer.txt").read_text().strip()
SCOPE14 = (EX / "good" / "baseline-failures-1.4.scope-sha3.txt").read_text().strip()


def _count_14():
    return json.loads(GOOD_14.read_text())["bundle"]["baseline_failures"]["count"]


def test_verify_1_4_rejected_by_default(tmp_path):
    code, checks, out = _run(tmp_path, GOOD_14, "--trust", FP14, "--require-scope", SCOPE14)
    assert code == 1 and out.rstrip().endswith("FAILED"), out
    assert checks["policy_baseline_failures"] is False
    # Authentic in every other respect: only the relying party's policy refuses it.
    assert all(v is True for k, v in checks.items() if k not in ("policy_baseline_failures", "verdict", "scope_override"))
    assert checks["ml_dsa_65_signature_over_bundle"] and checks["baseline_failures_well_formed"]


def test_verify_1_4_accepted_with_flag_at_count(tmp_path):
    code, checks, out = _run(tmp_path, GOOD_14, "--trust", FP14, "--require-scope", SCOPE14,
                             "--max-baseline-failures", str(_count_14()))
    assert code == 0 and out.rstrip().endswith("VERIFIED"), out
    assert checks["policy_baseline_failures"] is True and checks["verdict"] == "SHIP"
    # 1.4 extends 1.3: inference, eligibility and scope checks still run.
    for k in ("inference_leaf_count_matches", "merkle_root_recomputed_matches", "scope_hash_matches",
              "policy_hash_matches", "eligibility_findings_in_inventory", "required_scope_matches"):
        assert checks[k] is True, k


def test_verify_1_4_rejected_below_count(tmp_path):
    code, checks, _ = _run(tmp_path, GOOD_14, "--trust", FP14, "--max-baseline-failures", str(_count_14() - 1))
    assert code == 1 and checks["policy_baseline_failures"] is False


def test_verify_1_4_rejected_under_the_other_example_pin(tmp_path):
    code, checks, _ = _run(tmp_path, GOOD_14, "--trust", FP, "--max-baseline-failures", "100")
    assert code == 1 and checks["signer_pinned"] is False


def test_verify_1_3_counts_as_zero(tmp_path):
    code, checks, _ = _run(tmp_path, GOOD, "--trust", FP, "--max-baseline-failures", "0")
    assert code == 0 and checks["policy_baseline_failures"] is True
    code, checks, _ = _run(tmp_path, GOOD, "--trust", FP)
    assert code == 0 and "policy_baseline_failures" not in checks  # nothing new to check without the flag


def test_verify_unknown_1_6_still_fails(tmp_path):
    rec = json.loads(GOOD_14.read_text())
    rec["bundle"]["bundle_version"] = "1.6"
    p = tmp_path / "v16.json"; p.write_text(json.dumps(rec))
    code, checks, _ = _run(tmp_path, p, "--trust", FP14, "--max-baseline-failures", "100")
    assert code == 1 and checks["known_bundle_version"] is False


def test_verify_1_4_relabelled_1_5_fails(tmp_path):
    """Format 1.5 is known now: a 1.4 bundle relabelled 1.5 fails its signature and its missing system gates."""
    rec = json.loads(GOOD_14.read_text())
    rec["bundle"]["bundle_version"] = "1.5"
    p = tmp_path / "v15.json"; p.write_text(json.dumps(rec))
    code, checks, _ = _run(tmp_path, p, "--trust", FP14, "--max-baseline-failures", "100")
    assert code == 1 and checks["known_bundle_version"] is True
    assert checks["ml_dsa_65_signature_over_bundle"] is False and checks["system_gates_present"] is False


def test_verify_1_4_edited_list_fails_signature(tmp_path):
    rec = json.loads(GOOD_14.read_text())
    rec["bundle"]["baseline_failures"] = {"count": 0, "tests": [], "sha3": rec["bundle"]["baseline_failures"]["sha3"]}
    p = tmp_path / "e.json"; p.write_text(json.dumps(rec))
    code, checks, _ = _run(tmp_path, p, "--trust", FP14, "--max-baseline-failures", "100")
    assert code == 1 and checks["ml_dsa_65_signature_over_bundle"] is False


MALFORMED_14 = [None, [], "x", {"count": True, "tests": ["a"], "sha3": None}, {"count": 2, "tests": ["a"]},
                {"count": 1, "tests": [1]}, {"count": 2, "tests": ["b", "a"]}, {"count": 2, "tests": ["a", "a"]},
                {"count": 0, "tests": []}, {"count": 1, "tests": ["a"], "sha3": "0" * 64}]


@pytest.mark.parametrize("field", MALFORMED_14)
def test_malformed_1_4_field_fails_and_never_raises(field):
    v = _verifier()
    b = {"bundle_version": "1.4"}
    if field is not None:
        b["baseline_failures"] = dict(field) if isinstance(field, dict) else field
        if isinstance(field, dict) and "sha3" not in field:
            b["baseline_failures"]["sha3"] = v._sha3_json(field["tests"])
    checks = {}
    assert v._baseline_failures_ok(b) is False
    assert not v._policy(b, {"max_baseline_failures": 100}, checks) and checks["policy_baseline_failures"] is False


def test_well_formed_1_4_field_policy_logic():
    v = _verifier()
    tests = ["a::x", "b::y"]
    b = {"bundle_version": "1.4", "baseline_failures": {"count": 2, "tests": tests, "sha3": v._sha3_json(tests)}}
    assert v._baseline_failures_ok(b)
    for policy, passes in (({}, False), ({"max_baseline_failures": 1}, False), ({"max_baseline_failures": 2}, True)):
        checks = {}
        assert v._policy(b, policy, checks) is passes and checks["policy_baseline_failures"] is passes


@pytest.mark.parametrize("args", [("--max-baseline-failures", "-1"), ("--max-baseline-failures", "x"),
                                  ("--max-baseline-failures",)])
def test_bad_baseline_values_are_usage_errors(tmp_path, args):
    code, _, _ = _run(tmp_path, GOOD, "--trust", FP, *args)
    assert code == 2


def test_readme_documents_the_1_4_example():
    text = (EX / "README.md").read_text()
    assert "`good/baseline-failures-1.4.json`" in text and "`policy_baseline_failures`" in text
    assert FP14 in text and SCOPE14 in text and "--only baseline-failures-1.4" in text


@pytest.mark.parametrize("version", ["1.3", "1.2", "1.1", None])
def test_baseline_field_under_another_version_is_judged_and_malformed(version):
    v = _verifier()
    tests = ["a::x"]
    b = {"bundle_version": version, "baseline_failures": {"count": 1, "tests": tests, "sha3": v._sha3_json(tests)}}
    checks = {}
    assert v._baseline_failures_ok(b) is False
    assert not v._policy(b, {"max_baseline_failures": 100}, checks) and checks["policy_baseline_failures"] is False
    checks = {}
    assert not v._policy(b, {}, checks) and checks["policy_baseline_failures"] is False  # judged without the flag too
