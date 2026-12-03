"""The standalone verifier fails closed, never with a traceback, on malformed records and flag values."""
import copy
import json

import pytest

from test_verify_examples import EX, FP, SCOPE, _run

GOOD = json.loads((EX / "good" / "aegis-run.json").read_text())


def _write(tmp_path, rec):
    p = tmp_path / "rec.json"
    p.write_text(json.dumps(rec))
    return p


def _mut(path, value):
    rec = copy.deepcopy(GOOD)
    cur = rec
    for k in path[:-1]:
        cur = cur[k]
    cur[path[-1]] = value
    return rec


@pytest.mark.parametrize("path, value, extra", [
    (("bundle", "eligibility"), "not-an-object", ("--require-scope", SCOPE)),   # reported crash 1
    (("bundle", "subject"), ["not", "an", "object"], ()),                        # reported crash 2
    (("bundle", "eligibility", "policy"), 7, ()),
    (("bundle", "eligibility", "scope"), "x", ("--require-scope", SCOPE)),
    (("bundle", "eligibility", "findings"), [1, "two", None], ()),
    (("bundle", "eligibility", "findings"), "nope", ()),
    (("bundle", "signature"), "unsigned", ()),
    (("bundle", "mutation_gate"), [], ("--min-mutants", "1")),
    (("inventory",), "flat", ()),
    (("inventory", "findings"), {"a": 1}, ()),
    (("plan",), "flat", ()),
    (("policy_definition",), [], ()),
    (("scope_document",), "s", ()),
    (("inference",), "i", ()),
])
def test_malformed_fields_fail_without_traceback(tmp_path, path, value, extra):
    code, checks, out = _run(tmp_path, _write(tmp_path, _mut(path, value)), "--trust", FP, *extra)
    assert code == 1 and "Traceback" not in out and "FAILED" in out


@pytest.mark.parametrize("rec", [[], "string", 3, {"bundle": "x"}, {"bundle": []}])
def test_non_object_records_fail(tmp_path, rec):
    code, _, out = _run(tmp_path, _write(tmp_path, rec), "--trust", FP)
    assert code == 1 and "Traceback" not in out


def test_unparseable_json_fails(tmp_path):
    p = tmp_path / "rec.json"; p.write_text("{not json")
    code, _, out = _run(tmp_path, p, "--trust", FP)
    assert code == 1 and "Traceback" not in out and "record_well_formed" in out


@pytest.mark.parametrize("args", [
    ("--base-commit", "abc"), ("--base-commit", "zzzzzzzz"), ("--min-mutants", "-1"), ("--max-equivalent", "-2"),
    ("--require-scope", "deadbeef"), ("--require-scope", "g" * 64),
])
def test_malformed_flag_values_are_usage_errors(tmp_path, args):
    code, _, out = _run(tmp_path, EX / "good" / "aegis-run.json", "--trust", FP, *args)
    assert code == 2 and "Traceback" not in out


def test_good_bundle_still_verifies(tmp_path):
    code, checks, _ = _run(tmp_path, EX / "good" / "aegis-run.json", "--trust", FP, "--require-scope", SCOPE)
    assert code == 0 and checks["required_scope_matches"] is True
