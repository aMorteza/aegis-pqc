"""Every HOLD the engine can produce gets an actionable kind, and plans run in quantum-risk order."""
import os
import re

import pytest

from aegis.mcp_server import AegisTools, HOLD_KINDS
from aegis.planner import RISK_ORDER, plan, risk_rank
from aegis.scanner import scan_path

ROOT = os.path.join(os.path.dirname(__file__), "..")
SAMPLE = os.path.join(ROOT, "examples", "vuln-sample")


def kind(verdict):
    return AegisTools.explain_hold(None, verdict)["kind"]


@pytest.mark.parametrize("verdict,expected", [
    ("HOLD - precondition failed: no anchor finding", "precondition"),
    ("HOLD - out of pilot scope aegis-pilot@3: policy X25519 -> HYBRID-X25519-MLKEM768 not in scope", "scope"),
    ("HOLD - existing tests fail before any change (2 failed)", "baseline"),
    ("HOLD - uncommitted changes in the repository: tests/test_a.py", "workspace"),
    ("HOLD - could not check the git working tree: not a git repository", "workspace"),
    ("HOLD - signer unavailable: no bundle key", "signing"),
    ("HOLD - bundle unsigned (pqcrypto missing)", "signing"),
    ("HOLD - context too large: 3 files exceed 200000 bytes", "context"),
    ("HOLD - rollout shape: PQC call outside a helper callable at link/crypto.py:473", "patch"),
    ("HOLD - wire contract: side-channel hybrid field `sig_pqc`", "patch"),
    ("HOLD - post-patch re-scan: classical sign at a.py:3 in f (`k.sign(m)`) has no PQC companion", "patch"),
    ("HOLD - budget: 4 patch attempts failed", "budget"),
    ("HOLD - no mutants: the gate cannot judge this patch", "gate"),
    ("HOLD - mutation gate: 2 surviving mutant(s) after 3 test attempts", "gate"),
    ("HOLD - mutation gate not passed", "gate"),
    ("HOLD - dependency add failed: pqcrypto not allowlisted", "dependencies"),
    ("HOLD - refusal: declined: externally fixed wire format", "refusal"),
    ("HOLD - invalid_output: reply is not JSON", "model"),
    ("HOLD - max_tokens: reply truncated", "model"),
    ("HOLD - provider_error: Credit balance is too low", "model"),
    ("HOLD - unsupported: tool calling", "model"),
    ("HOLD - replay_divergence: call 3 asks propose_tests", "replay"),
    ("HOLD - internal: tree restore between late-check retries failed", "internal"),
    ("HOLD - awaiting_answer: patch did not apply", "retry"),
])
def test_each_hold_reason_has_its_kind(verdict, expected):
    assert kind(verdict) == expected


def test_words_in_the_detail_do_not_decide_the_kind():
    assert kind("HOLD - precondition failed: dependency on a mutation helper; refusal text") == "precondition"
    assert kind("HOLD - refusal: declined because the mutation gate would fail") == "refusal"


def test_free_text_and_older_wording_still_classify():
    assert kind("work item not eligible: low confidence") == "precondition"
    assert kind("") == "other"


def _engine_hold_reasons():
    """Every static "HOLD - <reason>" literal in the engine, plus every PortError kind (verdict f"HOLD - {kind}: ...")."""
    reasons, kinds = set(), set()
    for d, _, files in os.walk(os.path.join(ROOT, "aegis")):
        for name in files:
            if not name.endswith(".py"):
                continue
            src = open(os.path.join(d, name), encoding="utf-8").read()
            reasons |= {m.strip() for m in re.findall(r"""["']HOLD - ([a-z_][a-z_ ]*[a-z_])""", src)}
            kinds |= set(re.findall(r"""PortError\(["']([a-z_]+)["']""", src))
    return sorted(reasons), sorted(kinds)


def test_no_hold_the_engine_produces_falls_through_to_other():
    reasons, kinds = _engine_hold_reasons()
    assert reasons and kinds
    unclassified = [r for r in reasons if kind(f"HOLD - {r}: detail") == "other"]
    unclassified += [k for k in kinds if kind(f"HOLD - {k}: detail") == "other"]
    assert not unclassified, f"add these to HOLD_KINDS in aegis/mcp_server.py: {unclassified}"


def test_hold_kinds_table_is_well_formed():
    assert all(needle == needle.lower() and kind and text for needle, kind, text in HOLD_KINDS)


def test_risk_rank_puts_long_lived_tnfl_before_hndl_before_tnfl():
    assert RISK_ORDER == ("TNFL-long-lived", "HNDL", "TNFL")
    assert risk_rank(["HNDL", "TNFL-long-lived"]) == risk_rank(["TNFL-long-lived"]) == 0
    assert risk_rank(["HNDL"]) == 1 and risk_rank(["TNFL"]) == 2 and risk_rank([]) == 3


def test_plan_steps_run_in_risk_order_not_priority_string_order():
    steps = plan(scan_path(SAMPLE))["steps"]
    ranks = [risk_rank(s["risk_axes"]) for s in steps]
    assert ranks == sorted(ranks), [(s["algorithm"], s["risk_axes"]) for s in steps]
    long_lived = [i for i, s in enumerate(steps) if "TNFL-long-lived" in s["risk_axes"]]
    hndl_only = [i for i, s in enumerate(steps) if "HNDL" in s["risk_axes"] and "TNFL-long-lived" not in s["risk_axes"]]
    assert long_lived and hndl_only, "the sample must hold both kinds for this test to mean anything"
    assert max(long_lived) < min(hndl_only)


# ------------------------------------------------------------------ HOLD action policy (retry / change / stop)
from aegis.holds import CHANGE, HOLD_ACTIONS, RETRY, STOP, explain_hold, hold_action


def test_every_action_names_a_known_reason_and_a_next_step():
    needles = {n for n, _k, _t in HOLD_KINDS}
    assert set(HOLD_ACTIONS) <= needles
    assert all(a in (RETRY, CHANGE) and step for a, step in HOLD_ACTIONS.values())


@pytest.mark.parametrize("verdict,action", [
    ("HOLD - wire contract: billing/receipts.py: 1 side-channel hybrid site(s)", RETRY),
    ("HOLD - mutation gate: 2 surviving mutants", RETRY),
    ("HOLD - awaiting_answer: propose_patch", RETRY),
    ("HOLD - context too large: 3 files", CHANGE),
    ("HOLD - replay_divergence: transcript exhausted", CHANGE),
    ("HOLD - precondition failed: no anchor finding", STOP),
    ("HOLD - out of pilot scope aegis-pilot@3: conftest.py", STOP),
    ("HOLD - signer unavailable: run aegis keygen", STOP),
    ("HOLD - no mutants: nothing to judge", STOP),
    ("HOLD - dependency resolution failed: hashes", STOP),
    ("HOLD - budget", STOP),
    ("HOLD - something nobody has seen", STOP),
])
def test_hold_action_is_fail_closed(verdict, action):
    got = hold_action(verdict)
    assert got["action"] == action and got["next_step"]
    assert explain_hold(verdict)["action"] == action


def test_detail_words_never_upgrade_a_stop_to_a_retry():
    # "mutation" and "wire contract" inside the detail of a scope HOLD must not make it retryable.
    assert hold_action("HOLD - out of pilot scope: path mutation/wire contract")["action"] == STOP


def test_non_holds_have_no_next_step():
    assert hold_action("SHIP") == {"action": STOP, "next_step": ""}
    assert hold_action("NOT REQUESTED")["next_step"] == ""


def test_free_text_gets_the_same_action_as_its_kind():
    e = explain_hold("wire contract: billing/receipts.py: 1 side-channel hybrid site(s)")
    assert e["kind"] == "patch" and e["action"] == RETRY
    assert hold_action("") == {"action": STOP, "next_step": ""}
