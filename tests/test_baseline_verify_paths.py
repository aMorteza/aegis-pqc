"""Every Aegis verifier path rejects a format 1.4 bundle unless the relying party opts in (--max-baseline-failures)."""
import json
import os
from pathlib import Path

import pytest

from aegis import attest, dsse
from aegis.cli import main
from aegis.planner import plan
from aegis.scanner import scan_path
from aegis.signing import verify_bundle

ROOT = Path(__file__).parent.parent
EX14 = ROOT / "examples" / "verify" / "good" / "baseline-failures-1.4.json"
FP14 = (ROOT / "examples" / "verify" / "good" / "baseline-failures-1.4.trusted-signer.txt").read_text().strip()
SAMPLE = os.path.join(os.path.dirname(__file__), "..", "examples", "vuln-sample")
KNOWN = ["tests/test_a.py::test_one", "tests/test_b.py::test_two"]


def _record(baseline):
    """A run record signed by the session key: format 1.4 with two tolerated failures, or 1.3 without."""
    inv = scan_path(SAMPLE); pl = plan(inv)
    subject = {"repo": "svc", "work_item": "wi-1", "policy": "P",
               "base": {"git_commit": None, "tree_sha3": "aa" * 32}, "head": {"tree_sha3": "bb" * 32}}
    gate = {"passed": True, "killed": 3, "total_mutants": 3, "equivalent_mutants": []}
    b = attest.bundle(inv, pl, gate, inference=[], subject=subject, rollout={"strategy": "cutover"},
                      eligibility={"findings": [], "policy": {}, "scope": {}},
                      baseline_failures=attest.baseline_failures(KNOWN if baseline else ()))
    return {"inventory": inv, "plan": pl, "bundle": b}


@pytest.fixture(scope="module")
def rec14():
    r = _record(True)
    assert r["bundle"]["bundle_version"] == "1.4" and r["bundle"]["verdict"] == "SHIP"
    return r


@pytest.fixture(scope="module")
def rec13():
    r = _record(False)
    assert r["bundle"]["bundle_version"] == "1.3"
    return r


# ---------------------------------------------------------------- the one shared decision

def test_rejection_rule():
    rej = attest.baseline_failures_rejection
    b = {"bundle_version": "1.4", "baseline_failures": attest.baseline_failures(KNOWN)}
    assert "2 test(s)" in rej(b) and "--max-baseline-failures 2" in rej(b)
    assert "--max-baseline-failures 2" in rej(b, 1) and rej(b, 2) is None and rej(b, 9) is None
    assert rej({"bundle_version": "1.3"}) is None and rej({"bundle_version": "1.2"}) is None
    for bad in (None, {}, {"count": 2, "tests": KNOWN, "sha3": "0" * 64}, {**b["baseline_failures"], "count": True}):
        assert "malformed" in rej({"bundle_version": "1.4", "baseline_failures": bad}, 100)
    for cap in (-1, True, 1.0, "1"):
        with pytest.raises(ValueError):
            rej(b, cap)


# ---------------------------------------------------------------- signing.verify_bundle / aegis verify-bundle

def test_verify_bundle_function(rec14, rec13, aegis_home):
    fp = aegis_home["bundle"]
    ok, msg = verify_bundle(rec14["bundle"], [fp])
    assert not ok and "--max-baseline-failures 2" in msg
    assert verify_bundle(rec14["bundle"], [fp], 2)[0] and not verify_bundle(rec14["bundle"], [fp], 1)[0]
    assert verify_bundle(rec13["bundle"], [fp])[0]
    assert verify_bundle(rec14["bundle"], ["0" * 64], 9)[1].startswith("signer ")  # the pin is checked first


def test_verify_bundle_cli_on_the_signed_example(capsys):
    assert main(["verify-bundle", str(EX14), "--trust", FP14]) == 1
    assert "--max-baseline-failures 1" in capsys.readouterr().out
    assert main(["verify-bundle", str(EX14), "--trust", FP14, "--max-baseline-failures", "1"]) == 0
    assert main(["verify-bundle", str(EX14), "--trust", FP14, "--max-baseline-failures", "5"]) == 0


def test_verify_bundle_cli_older_bundle_unaffected(tmp_path, rec13, aegis_home):
    p = tmp_path / "r13.json"; p.write_text(json.dumps(rec13))
    assert main(["verify-bundle", str(p), "--trust", aegis_home["bundle"]]) == 0


@pytest.mark.parametrize("cmd", ["verify-bundle", "verify-dsse"])
@pytest.mark.parametrize("value", [["-1"], ["x"], []])
def test_verify_cli_bad_allowance_is_a_usage_error(cmd, value, capsys):
    assert main([cmd, str(EX14), "--trust", FP14, "--max-baseline-failures", *value]) == 2


# ---------------------------------------------------------------- DSSE

def test_dsse_inner_bundle_needs_the_allowance(tmp_path, rec14, rec13, aegis_home, capsys):
    fp = aegis_home["bundle"]
    env = dsse.envelope(rec14)
    ok, checks = dsse.verify(env, [fp])
    assert not ok and checks["envelope_signature"] and checks["inner_bundle"] is False
    assert "--max-baseline-failures 2" in checks["inner_bundle_reason"]
    ok, checks = dsse.verify(env, [fp], 2)
    assert ok and "inner_bundle_reason" not in checks, checks
    assert dsse.verify(dsse.envelope(rec13), [fp])[0]
    p = tmp_path / "e.dsse.json"; p.write_text(json.dumps(env))
    assert main(["verify-dsse", str(p), "--trust", fp]) == 1
    assert main(["verify-dsse", str(p), "--trust", fp, "--max-baseline-failures", "2"]) == 0


# ---------------------------------------------------------------- MCP aegis_verify

def test_mcp_verify_needs_the_allowance(tmp_path, rec14, rec13, aegis_home):
    pytest.importorskip("jsonschema")
    from aegis.mcp_server import AegisTools
    ws = tmp_path / "ws"; ws.mkdir()
    (ws / "r14.json").write_text(json.dumps(rec14)); (ws / "r13.json").write_text(json.dumps(rec13))
    tools = AegisTools(str(ws), sandbox="none", allow_unsandboxed=True)
    fp = aegis_home["bundle"]
    out = tools.verify("r14.json", [fp])
    assert out["ok"] is False and "--max-baseline-failures 2" in out["detail"]
    assert out["checks"]["inventory_hash_matches"] and out["checks"]["merkle_root_matches"]
    out = tools.verify("r14.json", [fp], max_baseline_failures=2)
    assert out["ok"] is True and out["bundle_version"] == "1.4", out
    assert tools.verify("r13.json", [fp])["ok"] is True
    for bad in (-1, True, "2"):
        assert tools.verify("r14.json", [fp], max_baseline_failures=bad)["ok"] is False


@pytest.mark.parametrize("version", ["1.3", "1.2", "1.5", None])
def test_baseline_field_under_another_version_is_rejected(version):
    b = {"bundle_version": version, "baseline_failures": attest.baseline_failures(KNOWN)}
    assert "malformed outside bundle format 1.4" in attest.baseline_failures_rejection(b, 100)
    assert attest.baseline_failures_rejection({"bundle_version": version}, 0) is None
