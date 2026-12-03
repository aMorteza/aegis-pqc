import base64
import json
import os

import pytest

from aegis import dsse
from aegis.attest import bundle
from aegis.cli import main
from aegis.planner import plan
from aegis.scanner import scan_path

SAMPLE = os.path.join(os.path.dirname(__file__), "..", "examples", "vuln-sample")


@pytest.fixture(scope="module")
def run_record():
    inv = scan_path(SAMPLE); pl = plan(inv)
    subject = {"repo": {"url": "https://example.com/svc.git"}, "work_item": "wi-1", "policy": "P",
               "base": {"git_commit": "0123456789abcdef0123456789abcdef01234567", "tree_sha3": "aa" * 32},
               "head": {"tree_sha3": "bb" * 32}}
    gate = {"passed": True, "killed": 3, "total_mutants": 3, "equivalent_mutants": []}
    return {"inventory": inv, "plan": pl, "bundle": bundle(inv, pl, gate, inference=[], subject=subject)}


def test_pae_matches_dsse_spec():
    assert dsse.pae("http://example.com/HelloWorld", b"hello world") == \
        b"DSSEv1 29 http://example.com/HelloWorld 11 hello world"


def test_round_trip_and_statement(run_record, aegis_home):
    env = dsse.envelope(run_record)
    st = json.loads(base64.b64decode(env["payload"]))
    assert st["_type"] == dsse.STATEMENT_TYPE and st["predicate"] == run_record["bundle"]
    assert st["subject"][0]["digest"] == {"sha3_256": "bb" * 32}
    assert st["subject"][1]["digest"]["gitCommit"].startswith("0123456")
    ok, checks = dsse.verify(env, [aegis_home["bundle"]])
    assert ok, checks


def test_remediation_subject_with_string_repo():
    # `aegis remediate` writes subject.repo as a string (remote URL or directory name), not {"url": ...}.
    b = {"subject": {"repo": "git@example.com:svc.git", "work_item": "wi-2",
                     "base": {"git_commit": "ab" * 20}, "head": {"tree_sha3": "cc" * 32}}}
    names = [s["name"] for s in dsse.statement(b)["subject"]]
    assert names == ["git@example.com:svc.git#wi-2", "git@example.com:svc.git#wi-2@base"]
    b["subject"]["repo"] = None
    assert dsse.statement(b)["subject"][0]["name"] == "repository#wi-2"


def test_inventory_only_subject(aegis_home):
    inv = scan_path(SAMPLE); b = bundle(inv, plan(inv))
    st = dsse.statement(b)
    assert st["subject"] == [{"name": "aegis-inventory", "digest": {"sha3_256": b["inventory_hash"]}}]


def test_unpinned_and_tampered_fail(run_record, aegis_home):
    env = dsse.envelope(run_record)
    assert not dsse.verify(env, ["00" * 32])[0]
    st = json.loads(base64.b64decode(env["payload"]))
    st["subject"][0]["digest"]["sha3_256"] = "cc" * 32  # retarget the subject
    bad = {**env, "payload": base64.b64encode(json.dumps(st).encode()).decode()}
    ok, checks = dsse.verify(bad, [aegis_home["bundle"]])
    assert not ok and checks["envelope_signature"] is False and checks["subject_matches_bundle"] is False
    wrong_type = {**env, "payloadType": "application/json"}
    assert not dsse.verify(wrong_type, [aegis_home["bundle"]])[0]
    garbage = {**env, "payload": "!!!"}
    ok, checks = dsse.verify(garbage, [aegis_home["bundle"]])
    assert not ok and checks["decode"].startswith("failed")


def test_refuses_unsigned_and_kms(run_record, monkeypatch):
    unsigned = {"bundle": {**run_record["bundle"], "signature": {"status": "UNSIGNED"}}}
    with pytest.raises(ValueError):
        dsse.envelope(unsigned)
    monkeypatch.setenv("AEGIS_SIGNER", "kms")
    with pytest.raises(RuntimeError):
        dsse.envelope(run_record)


def test_cli(run_record, aegis_home, tmp_path):
    rec = tmp_path / "run.json"; rec.write_text(json.dumps(run_record))
    assert main(["export-dsse", str(rec)]) == 0
    env = tmp_path / "run.dsse.json"
    assert main(["verify-dsse", str(env), "--trust", aegis_home["bundle"]]) == 0
    assert main(["verify-dsse", str(env), "--trust", "00" * 32]) == 1
