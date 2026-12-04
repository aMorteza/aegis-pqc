"""Rollout strategy (staged | cutover): scope key, policy hash binding, Orchestrator._strategy, CLI flag."""
import copy
import json
from types import SimpleNamespace

import pytest

from aegis import scope as scopes
from aegis.remediate.orchestrator import Orchestrator
from aegis.remediate.workitems import policy_by_id, policy_definition, policy_sha3

POL = "ED25519 -> HYBRID-ED25519-MLDSA65"


def _doc(**entry_extra):
    doc = copy.deepcopy(scopes.load(scopes.DEFAULT_SCOPE.replace("pilot-v3", "pilot-v2")).document)
    doc["policies"][0].update(entry_extra)
    return doc


def _write(tmp_path, doc):
    p = tmp_path / "s.json"; p.write_text(json.dumps(doc)); return str(p)


def _orch(**kw):
    return Orchestrator(None, SimpleNamespace(backend="none"), **kw)


def _item(language):
    return SimpleNamespace(language=language, policy=policy_by_id(POL))


def test_v3_is_default_and_staged():
    sc = scopes.load()
    assert sc.version == "3" and sc.rollout(POL) == "staged"


def test_v2_entry_without_rollout_is_cutover():
    sc = scopes.load(scopes.DEFAULT_SCOPE.replace("pilot-v3", "pilot-v2"))
    assert "rollout" not in sc.entry(POL) and sc.rollout(POL) == "cutover"


def test_bad_rollout_value_rejected(tmp_path):
    with pytest.raises(scopes.ScopeError, match=r"rollout must be one of .*got 'canary'"):
        scopes.load(_write(tmp_path, _doc(rollout="canary")))
    with pytest.raises(scopes.ScopeError):  # other unknown entry keys are still rejected
        scopes.load(_write(tmp_path, _doc(extra=1)))
    assert scopes.load(_write(tmp_path, _doc(rollout="cutover"))).rollout(POL) == "cutover"


def test_policy_definition_hash_differs_by_strategy():
    p = policy_by_id(POL)
    a, b = policy_definition(p, "Python", "staged"), policy_definition(p, "Python", "cutover")
    assert a["rollout"] == "staged" and b["rollout"] == "cutover"
    assert policy_definition(p, "Python") == b
    assert policy_sha3(p, "Python", "staged") != policy_sha3(p, "Python", "cutover")


def test_go_item_is_always_cutover():
    assert _orch(rollout="staged")._strategy(_item("Go")) == "cutover"


def test_python_strategy_override_and_scope():
    assert _orch()._strategy(_item("Python")) == "staged"
    assert _orch(rollout="cutover")._strategy(_item("Python")) == "cutover"
    with pytest.raises(ValueError):
        _orch(rollout="canary")


def test_eligibility_hash_follows_strategy():
    from pathlib import Path

    from aegis.remediate import eligibility as elig
    from aegis.remediate.workitems import plan
    from aegis.scanner import scan_path
    repo = Path(__file__).parent / "fixtures" / "remediation" / "jwt_eddsa"
    inv = scan_path(str(repo))
    w = plan(inv)[0][0]
    py = w.language == "Python"
    sc = scopes.load()
    assert elig.check(w, inv, sc)["policy"]["sha3"] == policy_sha3(w.policy, w.language, "staged" if py else "cutover")
    assert elig.check(w, inv, sc, False, "cutover")["policy"]["sha3"] == policy_sha3(w.policy, w.language, "cutover")


def test_cli_rollout_flag_parses(monkeypatch, tmp_path):
    from aegis import cli
    seen = {}

    class Stop(Exception):
        pass

    def fake(port, sandbox, budgets, **kw):
        seen.update(kw); raise Stop

    monkeypatch.setattr("aegis.remediate.orchestrator.Orchestrator", fake)
    monkeypatch.setattr(cli, "_make_port", lambda a: None)
    with pytest.raises(Stop):
        cli.remediate_cmd([str(tmp_path), "--out", str(tmp_path / "o"), "--rollout", "cutover"])
    assert seen["rollout"] == "cutover"
    with pytest.raises(Stop):
        cli.remediate_cmd([str(tmp_path), "--out", str(tmp_path / "o")])
    assert seen["rollout"] is None
