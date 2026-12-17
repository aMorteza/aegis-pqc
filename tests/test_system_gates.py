"""Layer 5: system-level attestation gates (bundle format 1.5, aegis/system_gates.py)."""
import copy
import importlib.util
import json
import os
import textwrap
from pathlib import Path

import pytest

from aegis import attest, system_gates as sg
from aegis.holds import explain_hold, hold_action

ROOT = Path(__file__).resolve().parent.parent


def _verifier():
    spec = importlib.util.spec_from_file_location("aegis_verify_sg", ROOT / "tools" / "aegis-verify.py")
    m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
    return m


def _write(root, files):
    for rel, body in files.items():
        p = Path(root) / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(body).lstrip("\n"))
    return str(root)


CLEAN = """
from pqcrypto.sign import ml_dsa_65
def issue(sk, msg):
    return ml_dsa_65.sign(sk, msg)
"""
KEYED = """
from pqcrypto.sign import ml_dsa_65
SEEN = {}
def issue(sk, msg):
    s = ml_dsa_65.sign(sk, msg)
    SEEN[s] = msg
    return s
"""
COOKIE = """
import base64
from pqcrypto.sign import ml_dsa_65
def login(resp, sk, msg):
    s = ml_dsa_65.sign(sk, msg)
    resp.set_cookie("sig", base64.b64encode(s).decode())
"""


def _runs(seeded=True, unseeded=True):
    return [{"regime": "seeded", "seed": 0, "passed": seeded, "returncode": 0 if seeded else 1},
            {"regime": "unseeded", "passed": unseeded, "returncode": 0 if unseeded else 1}]


def _gates(tmp_path, body=CLEAN, runs=None, caps=None):
    root = _write(tmp_path / "t", {"svc.py": body, "tests/test_svc.py": KEYED})
    taint, ev = sg.taint_gate(root, ("svc.py", "tests/test_svc.py"))
    transport = sg.transport_gate(root, ("svc.py",), caps or dict(sg.load_caps(root)))
    return sg.build(taint, sg.fuzz_gate(_runs() if runs is None else runs), transport), {"taint_sinks_clean": ev}


# ------------------------------------------------------------------------------- gate producers
def test_clean_item_passes_every_gate(tmp_path):
    g, ev = _gates(tmp_path)
    assert sg.system_gate_problems(g) == [] and sg.system_gates_passed(g, require=True)
    t = g["gates"]["taint_sinks_clean"]
    assert (t["status"], t["unresolved"], t["files_scanned"]) == ("passed", 0, 1)   # the test file is not scanned
    assert ev == {"taint_sinks_clean": []} and t["findings_sha3"] == sg.system_gates_sha3([])


def test_keyed_hybrid_signature_fails_taint_gate(tmp_path):
    g, ev = _gates(tmp_path, KEYED)
    t = g["gates"]["taint_sinks_clean"]
    assert t["status"] == "failed" and t["unresolved"] == 1 and t["counts"]["map_key"] == 1
    assert t["findings_sha3"] == sg.system_gates_sha3(ev["taint_sinks_clean"]) and sg.failed_names(g) == [
        "taint_sinks_clean"]


def test_utf8_bom_file_is_scanned_not_unparsed(tmp_path):
    (tmp_path / "svc.py").write_bytes(b"\xef\xbb\xbf" + textwrap.dedent(CLEAN).lstrip("\n").encode())
    gate, _ = sg.taint_gate(str(tmp_path), ("svc.py",))
    assert gate["status"] == "passed" and gate["files_unparsed"] == 0 and gate["files_scanned"] == 1


def test_unparsable_python_fails_taint_gate(tmp_path):
    root = _write(tmp_path, {"svc.py": "def broken(:\n"})
    gate, _ = sg.taint_gate(root, ("svc.py",))
    assert gate["status"] == "failed" and gate["files_unparsed"] == 1 and gate["unresolved"] == 0


def test_transport_gate_cookie_over_cap_and_header_within(tmp_path):
    g, _ = _gates(tmp_path, COOKIE)
    tr = g["gates"]["transport_boundary_check"]
    assert tr["status"] == "failed" and tr["violations"] == 1
    (o,) = tr["objects"]
    assert (o["sink"], o["cap"], o["unit"]) == ("cookie", 4096, "chars") and o["needed"] > 4096
    assert g["gates"]["taint_sinks_clean"]["status"] == "passed"   # caps belong to the transport gate only
    hdr = COOKIE.replace('resp.set_cookie("sig", ', 'resp.add_header("X-Sig", ')
    g2, _ = _gates(tmp_path / "h", hdr)
    assert g2["gates"]["transport_boundary_check"]["status"] == "passed"
    assert g2["gates"]["transport_boundary_check"]["objects_checked"] == 1


def test_caps_come_from_pristine_file_and_fail_closed(tmp_path):
    pre = _write(tmp_path / "pre", {".aegis/transport-caps.json": json.dumps({"cookie": 8192})})
    assert sg.load_caps(pre) == {"cookie": 8192}
    assert sg.load_caps(str(tmp_path / "none")) == dict(sg.load_caps(str(tmp_path / "none")))
    for bad in ({"cookie": 0}, {"carrier_pigeon": 10}, [], {"cookie": True}):
        _write(tmp_path / "bad", {".aegis/transport-caps.json": json.dumps(bad)})
        with pytest.raises(ValueError):
            sg.load_caps(str(tmp_path / "bad"))


@pytest.mark.parametrize("runs,status", [
    (_runs(), "passed"),
    (_runs(unseeded=False), "failed"),
    (_runs()[:1], "failed"),           # both regimes are required
    ([], "failed"),
])
def test_fuzz_gate_needs_both_regimes_passing(runs, status):
    g = sg.fuzz_gate(runs)
    assert g["status"] == status and g["total_runs"] == len(runs)


def test_entropy_commands_prefix_env():
    (seeded, s_argv), (unseeded, u_argv) = sg.entropy_commands(["python", "-m", "pytest", "-q"], (7,), 1)
    assert seeded == {"regime": "seeded", "seed": 7}
    assert s_argv == ["env", "PYTHONHASHSEED=7", "AEGIS_ENTROPY_SEED=7", "python", "-m", "pytest", "-q"]
    assert unseeded == {"regime": "unseeded"} and u_argv[:4] == ["env", "-u", "AEGIS_ENTROPY_SEED",
                                                                  "PYTHONHASHSEED=random"]


def test_non_python_item_is_not_applicable(tmp_path):
    gate, ev = sg.taint_gate(_write(tmp_path, {"main.go": "package main\n"}), ("main.go",))
    assert gate["status"] == "not_applicable" and gate["reason"] and ev == []


# ------------------------------------------------------------------------------- self-consistency (tamper)
def _mut(g, path, value):
    g = copy.deepcopy(g)
    cur = g
    for k in path[:-1]:
        cur = cur[k]
    if value is KeyError:
        del cur[path[-1]]
    else:
        cur[path[-1]] = value
    return g


@pytest.mark.parametrize("path,value,needle", [
    (("gates", "taint_sinks_clean", "unresolved"), 1, "unresolved != sum(counts)"),
    (("gates", "taint_sinks_clean", "status"), "failed", "contradicts"),
    (("gates", "taint_sinks_clean", "unresolved"), True, "malformed"),
    (("gates", "state_equivalence_fuzz_runs", "total_runs"), 5, "do not match"),
    (("gates", "state_equivalence_fuzz_runs", "runs", 1, "passed"), False, "do not match"),
    (("gates", "state_equivalence_fuzz_runs", "runs", 1, "regime"), "seeded", "malformed"),
    (("gates", "transport_boundary_check", "caps", "cookie"), 1 << 20, "caps_sha3"),
    (("gates", "transport_boundary_check", "objects"), "none", "malformed"),
    (("gates", "transport_boundary_check"), KeyError, "exactly"),
    (("gates", "taint_sinks_clean", "status"), "skipped", "status not one of"),
    (("schema",), "v0", "schema"),
])
def test_inconsistent_or_malformed_gates_are_named(tmp_path, path, value, needle):
    g, _ = _gates(tmp_path)
    bad = sg.system_gate_problems(_mut(g, path, value))
    assert bad and any(needle in b for b in bad), bad


def test_problems_never_raise_on_junk():
    for junk in (None, [], "x", {"schema": sg.SYSTEM_GATES_SCHEMA, "gates": []},
                 {"schema": sg.SYSTEM_GATES_SCHEMA, "gates": {n: {"status": "not_applicable"} for n in
                                                              sg.SYSTEM_GATE_NAMES}}):
        assert sg.system_gate_problems(junk)


# ------------------------------------------------------------------------------- bundle SHIP / HOLD
INV = {"findings": [], "by_algorithm": {}}
PLAN = {"steps": []}
PASSED = {"passed": True, "killed": 3, "total_mutants": 3, "equivalent_mutants": []}
ROLLOUT = {"strategy": "cutover"}


def test_bundle_15_ship_only_when_gates_pass(tmp_path, aegis_home):
    g, _ = _gates(tmp_path)
    b = attest.bundle(INV, PLAN, PASSED, rollout=ROLLOUT, system_gates=g)
    assert (b["bundle_version"], b["verdict"], b["system_gates"]) == ("1.5", "SHIP", g)
    bad, _ = _gates(tmp_path / "k", KEYED, runs=_runs(unseeded=False))
    h = attest.bundle(INV, PLAN, PASSED, rollout=ROLLOUT, system_gates=bad)
    assert h["verdict"] == "HOLD - system gate: state_equivalence_fuzz_runs, taint_sinks_clean not passed"
    assert explain_hold(h["verdict"])["kind"] == "gate" and hold_action(h["verdict"])["action"] == "stop"
    m = attest.bundle(INV, PLAN, {**PASSED, "passed": False}, rollout=ROLLOUT, system_gates=bad)
    assert m["verdict"] == "HOLD - mutation gate not passed"           # the mutation gate keeps its own reason
    assert attest.bundle(INV, PLAN, PASSED, rollout=ROLLOUT)["bundle_version"] == "1.3"   # opt-in for callers


def test_bundle_15_needs_rollout_and_sound_gates(tmp_path):
    g, _ = _gates(tmp_path)
    with pytest.raises(ValueError, match="rollout record"):
        attest.bundle(INV, PLAN, PASSED, system_gates=g)
    with pytest.raises(ValueError, match="malformed system_gates"):
        attest.bundle(INV, PLAN, PASSED, rollout=ROLLOUT, system_gates=_mut(g, ("gates", "taint_sinks_clean",
                                                                                 "unresolved"), 2))


def _resign(b):
    from aegis.signing import sign_message
    body = {k: v for k, v in b.items() if k != "signature"}
    return {**body, "signature": sign_message(attest.signing_message(body))}


def test_in_package_verifier_rejects_resigned_inconsistent_bundles(tmp_path, aegis_home):
    from aegis.signing import verify_bundle
    fp = [aegis_home["bundle"]]
    g, _ = _gates(tmp_path)
    b = attest.bundle(INV, PLAN, PASSED, rollout=ROLLOUT, system_gates=g)
    assert verify_bundle(b, fp)[0] is True and verify_bundle(b, fp, require_system_gates=True)[0] is True
    edited = copy.deepcopy(b); edited["system_gates"]["gates"]["taint_sinks_clean"]["unresolved"] = 0
    edited["system_gates"]["gates"]["state_equivalence_fuzz_runs"]["runs"][1]["passed"] = False
    assert verify_bundle(edited, fp)[0] is False                                  # signature
    failing, _ = _gates(tmp_path / "f", KEYED)
    lie = _resign({**b, "system_gates": failing})                                 # signer claims SHIP over a fail
    ok, why = verify_bundle(lie, fp)
    assert not ok and "SHIP verdict with failing system gate(s): taint_sinks_clean" in why
    omitted = _resign({k: v for k, v in b.items() if k != "system_gates"})
    ok, why = verify_bundle(omitted, fp)
    assert not ok and "omits its system_gates" in why
    wrong_version = _resign({**b, "bundle_version": "1.3"})
    ok, why = verify_bundle(wrong_version, fp)
    assert not ok and "malformed outside bundle format 1.5" in why
    old = attest.bundle(INV, PLAN, PASSED, rollout=ROLLOUT)
    assert verify_bundle(old, fp)[0] is True
    ok, why = verify_bundle(old, fp, require_system_gates=True)
    assert not ok and "has no system gates" in why


def test_not_applicable_accepted_unless_required(aegis_home):
    from aegis.signing import verify_bundle
    na = {"status": "not_applicable", "reason": "not implemented for Go"}
    b = attest.bundle(INV, PLAN, PASSED, rollout=ROLLOUT, system_gates=sg.build(dict(na), dict(na), dict(na)))
    assert b["verdict"] == "SHIP" and verify_bundle(b, [aegis_home["bundle"]])[0] is True
    ok, why = verify_bundle(b, [aegis_home["bundle"]], require_system_gates=True)
    assert not ok and "not applicable, but required" in why


# ------------------------------------------------------------------------------- standalone verifier
def _verify(rec, fp, *flags, any_verdict=False):
    policy = {"require_system_gates": True} if "--require-system-gates" in flags else {}
    return _verifier().verify_bundle(rec, {fp}, any_verdict=any_verdict, policy=policy)


def _with_gates(rec, gates, evidence, verdict=None):
    """The real run record with other (re-signed) system gates: what a dishonest or buggy signer could produce."""
    out = copy.deepcopy(rec)
    out["bundle"] = _resign({**rec["bundle"], "system_gates": gates, **({"verdict": verdict} if verdict else {})})
    out["system_gates_evidence"] = evidence
    return out


def test_standalone_verifier_on_a_real_15_run_record(tmp_path, aegis_home):
    from test_finding_scope import _ship
    fp = aegis_home["bundle"]
    _, rec = _ship(tmp_path)
    ok, checks = _verify(rec, fp, "--require-system-gates")
    assert ok, checks
    for k in ("system_gates_present", "system_gates_consistent", "system_gates_support_verdict",
              "system_gates_evidence_matches", "policy_system_gates"):
        assert checks[k] is True, k

    # the in-package CLI path applies the same rule
    from aegis.cli import main as cli
    f = tmp_path / "rec.json"; f.write_text(json.dumps(rec))
    assert cli(["verify-bundle", str(f), "--trust", fp, "--require-system-gates"]) == 0

    # edited signed gate field: the signature fails
    edited = copy.deepcopy(rec)
    edited["bundle"]["system_gates"]["gates"]["transport_boundary_check"]["caps"] = {"cookie": 1 << 30}
    ok, checks = _verify(edited, fp)
    assert not ok and checks["ml_dsa_65_signature_over_bundle"] is False

    # a validly signed SHIP over a failing gate: authentic, but the verdict is not supported
    keyed, ev = _gates(tmp_path / "k", KEYED)
    lie = _with_gates(rec, keyed, ev)
    ok, checks = _verify(lie, fp)
    assert not ok and checks["ml_dsa_65_signature_over_bundle"] is True
    assert checks["system_gates_support_verdict"] is False

    # an honest HOLD over the same gate verifies with --any-verdict, never as a SHIP
    hold = _with_gates(rec, keyed, ev, verdict="HOLD - system gate: taint_sinks_clean not passed")
    ok, checks = _verify(hold, fp, any_verdict=True)
    assert ok, checks
    assert _verify(hold, fp)[0] is False

    # evidence tampered with, or omitted from the run record
    tampered = copy.deepcopy(hold); tampered["system_gates_evidence"]["taint_sinks_clean"][0]["line"] += 1
    ok, checks = _verify(tampered, fp, any_verdict=True)
    assert not ok and checks["system_gates_evidence_matches"] is False
    dropped = {k: v for k, v in hold.items() if k != "system_gates_evidence"}
    ok, checks = _verify(dropped, fp, any_verdict=True)
    assert not ok and checks["system_gates_evidence_matches"] is False

    # gates omitted, or malformed, under 1.5
    omitted = copy.deepcopy(rec)
    omitted["bundle"] = _resign({k: v for k, v in rec["bundle"].items() if k != "system_gates"})
    ok, checks = _verify(omitted, fp)
    assert not ok and checks["system_gates_present"] is False
    junk = _with_gates(rec, ["passed"], {})
    ok, checks = _verify(junk, fp)
    assert not ok and checks["system_gates_consistent"] is False

    # not_applicable gates verify by default, and fail --require-system-gates
    na = {"status": "not_applicable", "reason": "not implemented for Go"}
    na_rec = _with_gates(rec, sg.build(dict(na), dict(na), dict(na)), {})
    assert _verify(na_rec, fp)[0] is True
    ok, checks = _verify(na_rec, fp, "--require-system-gates")
    assert not ok and checks["policy_system_gates"] is False


def test_standalone_cli_require_system_gates_rejects_older_bundles():
    v = _verifier()
    good = ROOT / "examples" / "verify" / "good" / "aegis-run.json"
    fp = (ROOT / "examples" / "verify" / "trusted-signer.txt").read_text().split()[0]
    assert json.loads(good.read_text())["bundle"]["bundle_version"] == "1.3"
    assert v.main(["bundle", str(good), "--trust", fp]) == 0
    assert v.main(["bundle", str(good), "--trust", fp, "--require-system-gates"]) == 1


def test_shared_block_is_verbatim_in_standalone_verifier():
    def block(path):
        s = Path(path).read_text()
        return s[s.index("# ---- BEGIN SHARED SYSTEM GATES"):s.index("# ---- END SHARED SYSTEM GATES ----")]
    assert block(ROOT / "aegis" / "system_gates.py") == block(ROOT / "tools" / "aegis-verify.py")


# ------------------------------------------------------------------------------- orchestrator end to end
def test_orchestrator_ship_signs_passing_system_gates(tmp_path, aegis_home):
    from test_finding_scope import _ship
    it, record = _ship(tmp_path)
    b = record["bundle"]
    assert b["bundle_version"] == "1.5" and b["verdict"] == "SHIP"
    gates = b["system_gates"]["gates"]
    assert {n: g["status"] for n, g in gates.items()} == {n: "passed" for n in sg.SYSTEM_GATE_NAMES}
    runs = gates["state_equivalence_fuzz_runs"]["runs"]
    assert [r["regime"] for r in runs] == ["seeded", "unseeded"] and all(r["passed"] for r in runs)
    assert record["system_gates_evidence"] == {"taint_sinks_clean": []}
    from types import SimpleNamespace
    from aegis.remediate.orchestrator import _item_changed
    written = _item_changed(SimpleNamespace(applied_diff=it["applied_diff"], gate=it["gate"],
                                            rollout_helper=it["rollout_helper"]))
    scanned = sg.item_python_files(str(tmp_path / "out" / "tree"), set(it["files"]) | written)
    assert set(scanned) - set(it["files"]), "the patch should have written a module outside the planned files"
    assert gates["taint_sinks_clean"]["files_scanned"] == len(scanned)
    ok, checks = _verify(record, aegis_home["bundle"], "--require-system-gates")
    assert ok, checks


def test_orchestrator_holds_when_unseeded_entropy_run_fails(tmp_path, aegis_home, monkeypatch):
    from aegis.remediate.orchestrator import Orchestrator
    from aegis.sandbox import SandboxResult
    from test_finding_scope import FIX, _orch
    from test_remediate import WRAPPER_STRONG, good_script, make_test_proposal
    real = Orchestrator._run_tests

    def flaky(self, tree, cmd):
        if "PYTHONHASHSEED=random" in cmd:
            return SandboxResult(1, "1 failed", "", False, True, "none")
        return real(self, tree, cmd)
    monkeypatch.setattr(Orchestrator, "_run_tests", flaky)
    w, p = good_script("wrapper")
    o, _ = _orch([p, make_test_proposal(w.id, WRAPPER_STRONG)], attempts=4, rollout="cutover")
    rec = o.run(str(FIX / "wrapper" / "before"), str(tmp_path / "out"))
    (it,) = rec["items"]
    assert it["verdict"] == "HOLD - system gate: state_equivalence_fuzz_runs not passed", it["transitions"][-2:]
    runs = it["bundle"]["system_gates"]["gates"]["state_equivalence_fuzz_runs"]["runs"]
    assert [(r["regime"], r["passed"]) for r in runs] == [("seeded", True), ("unseeded", False)]
    from aegis.signing import verify_bundle
    assert verify_bundle(it["bundle"], [aegis_home["bundle"]])[0] is True    # an honest, signed HOLD
    out, before = tmp_path / "out" / "tree", FIX / "wrapper" / "before"     # tree restored, nothing attested
    for f in before.rglob("*.py"):
        assert (out / f.relative_to(before)).read_text() == f.read_text()
    assert not (out / ".aegis" / "attestations").exists() and not it.get("pr")


def test_gates_scan_files_the_patch_wrote(tmp_path):
    """A new module the patch adds is scanned even though planning never listed it."""
    from types import SimpleNamespace
    from aegis.remediate.orchestrator import Orchestrator
    from aegis.sandbox import SandboxResult
    tree = _write(tmp_path / "tree", {"svc.py": CLEAN, "cache.py": KEYED})
    pre = _write(tmp_path / "pre", {"svc.py": "x = 1\n"})
    diff = "--- /dev/null\n+++ b/cache.py\n@@ -0,0 +1 @@\n+x\n"
    stub = SimpleNamespace(entropy_seeds=(0,), entropy_unseeded=1, known=frozenset(), _judge=Orchestrator._judge,
                           _run_tests=lambda t, argv: SandboxResult(0, "1 passed", "", False, True, "none"))
    w = SimpleNamespace(language="Python", files=("svc.py",))
    it = SimpleNamespace(applied_diff=diff, gate={"new_tests": []}, rollout_helper=None)
    gates, ev = Orchestrator._system_gates(stub, tree, pre, w, it, ["python", "-m", "pytest"])
    t = gates["gates"]["taint_sinks_clean"]
    assert t["status"] == "failed" and t["files_scanned"] == 2 and ev["taint_sinks_clean"][0]["file"] == "cache.py"
    assert gates["gates"]["state_equivalence_fuzz_runs"]["status"] == "passed"
    go = SimpleNamespace(language="Go", files=("main.go",))
    na, ev = Orchestrator._system_gates(stub, tree, pre, go, it, ["go", "test"])
    assert {g["status"] for g in na["gates"].values()} == {"not_applicable"} and ev == {}


def test_orchestrator_rejects_no_entropy_runs():
    from aegis.remediate.orchestrator import Orchestrator
    with pytest.raises(ValueError, match="seeded and one unseeded"):
        Orchestrator(None, None, entropy_seeds=(), allow_unsandboxed=True)
