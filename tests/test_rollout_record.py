"""Signed rollout record (bundle format 1.3), run record and PR section."""
import copy
import re
from pathlib import Path

import pytest

from aegis import attest, rollout_helper
from aegis.data import aegis_pqc_rollout
from aegis.remediate import rollout_record as rr

ROOT = Path(__file__).resolve().parent.parent
SPEC = (ROOT / "docs" / "superpowers" / "specs" / "2026-12-04-wire-compat-rollout-design.md").read_text()


def test_staged_record_shape():
    r = rr.record("staged", "auth/aegis_pqc_rollout.py")
    assert list(r) == ["strategy", "setting", "modes", "default", "protection_at_default", "helper", "steps", "risks"]
    assert r["strategy"] == "staged" and r["setting"] == "AEGIS_PQC_SIGNATURE_MODE"
    assert r["modes"] == ["classical", "accept-both", "sign-hybrid", "hybrid-only"]
    assert r["default"] == "accept-both" and r["protection_at_default"] == "none"
    assert r["helper"] == {"file": "auth/aegis_pqc_rollout.py", "version": aegis_pqc_rollout.HELPER_VERSION,
                           "sha3": rollout_helper.SHA3}
    assert len(r["steps"]) == 5 and len(r["risks"]) == 2
    for text in r["steps"] + r["risks"]:  # verbatim from the spec's §6 JSON
        assert '"' + text + '"' in SPEC, text
    assert "pqc_public_key_bytes()" in r["steps"][1] and "AEGIS_PQC_PEER_KEYS" in r["steps"][1]


def test_cutover_record():
    assert rr.record("cutover", None) == {"strategy": "cutover"}


def test_pr_section_lists_steps_and_size_risk():
    r = rr.record("staged", "x/aegis_pqc_rollout.py")
    s = rr.pr_section(r)
    assert s.startswith("## Rollout")
    assert "3.4 KB" in s and "AEGIS_PQC_SIGNATURE_MODE" in s
    assert all(step in s for step in r["steps"]) and all(m in s for m in r["modes"])
    assert "cutover" in rr.pr_section(rr.record("cutover", None)).lower()
    assert rr.KNOWN_LIMIT in s and "Known limit:" in s
    assert rr.KNOWN_LIMIT not in rr.pr_section(rr.record("cutover", None))
    assert all(rr.KNOWN_LIMIT not in str(v) for v in r.values())   # PR text only, never in the signed record


def test_record_uses_helper_constants():
    r = rr.record("staged", "x/aegis_pqc_rollout.py")
    assert r["setting"] == aegis_pqc_rollout.SETTING and r["modes"] == list(aegis_pqc_rollout.MODES)
    assert r["default"] == aegis_pqc_rollout.DEFAULT


def _verifier():
    import importlib.util
    spec = importlib.util.spec_from_file_location("aegis_verify", ROOT / "tools" / "aegis-verify.py")
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m


def test_bundle_13_signed_and_verifies(tmp_path, aegis_home):
    from test_finding_scope import _ship
    it, record = _ship(tmp_path)
    b = record["bundle"]
    assert b["bundle_version"] == "1.3" and b["rollout"] == {"strategy": "cutover"} and it["rollout"] == b["rollout"]
    v = _verifier()
    ok, checks = v.verify_bundle(record, {aegis_home["bundle"]})
    assert ok, checks
    # the rollout record is signed: editing it breaks verification
    bad = copy.deepcopy(record)
    bad["bundle"]["rollout"] = rr.record("staged", "x.py")
    ok, _ = v.verify_bundle(bad, {aegis_home["bundle"]})
    assert not ok


def test_bundle_without_rollout_stays_12(aegis_home):
    from aegis.planner import plan as make_plan
    from aegis.scanner import scan_path
    inv = scan_path(str(ROOT / "tests" / "fixtures" / "remediation" / "wrapper" / "before"))
    b = attest.bundle(inv, make_plan(inv), eligibility={"findings": [], "policy": {}, "scope": {}})
    assert b["bundle_version"] == "1.2" and "rollout" not in b


def test_pr_section_appended_after_model_text_and_no_notice_for_cutover(tmp_path, aegis_home, capsys):
    from test_remediate import PR_DESC, WRAPPER_STRONG, good_script, make_test_proposal, run
    w, p = good_script("wrapper")
    rec, _ = run(tmp_path, "wrapper", [p, make_test_proposal(w.id, WRAPPER_STRONG), PR_DESC], rollout="cutover")
    (it,) = rec["items"]
    assert it["verdict"] == "SHIP" and it["pr"]["title"] == PR_DESC["title"]  # the model's text is kept
    assert it["pr"]["rollout_section"].startswith("## Rollout")
    body = it["pr"]["summary"]  # the text a person copies: model text first, then the section
    assert body.startswith(PR_DESC["summary"]) and body.endswith(it["pr"]["rollout_section"])
    assert body.index(PR_DESC["summary"]) < body.index("## Rollout")
    assert it["rollout"] == {"strategy": "cutover"}
    assert rr.NOTICE not in capsys.readouterr().out


@pytest.mark.parametrize("strategy,verdict,notice", [("staged", "SHIP", True), ("staged", "HOLD - x", False),
                                                      ("cutover", "SHIP", False)])
def test_notice_printed_once_only_for_staged_ship(tmp_path, aegis_home, capsys, monkeypatch, strategy, verdict, notice):
    from aegis.remediate.orchestrator import Orchestrator

    def fake(self, tree, w, it, cmd, inv):
        it.rollout = rr.record(strategy, "h.py"); it.verdict = verdict
    monkeypatch.setattr(Orchestrator, "_run_item", fake)
    from test_remediate import run
    run(tmp_path, "wrapper", [], rollout=strategy)
    assert capsys.readouterr().out.count(rr.NOTICE) == (1 if notice else 0)
