"""Deterministic-first remediation (aegis/remediate/rule_first.py)."""
import json
import os
import shutil
import subprocess
import sys

from aegis import scope as scopes
from aegis.inference.adapters import RecordedPort
from aegis.remediate import rule_first
from aegis.remediate.orchestrator import Budgets, Orchestrator
from aegis.sandbox import SandboxRunner
from test_remediate import FIX, PR_DESC, TOKEN_TESTS, good_script, items_for, make_test_proposal

ROOT = os.path.join(os.path.dirname(__file__), "..")
QUAL = scopes.QUALIFICATION_SCOPE


def _run(tmp_path, name, script, rule_first_on=True, src=None):
    port = RecordedPort(script)
    o = Orchestrator(port, SandboxRunner(backend="none"), Budgets(patch_attempts=4, test_attempts=3),
                     allow_unsandboxed=True, rule_first=rule_first_on, scope=scopes.load(QUAL))
    return o.run(src or os.path.join(FIX, name, "before"), str(tmp_path / "out")), port


def test_template_patch_ships_without_a_model_patch_call(tmp_path, aegis_home):
    (w,) = items_for("token")
    script = [make_test_proposal(w.id, TOKEN_TESTS, path="tests/test_pqc_token.py"), PR_DESC]
    rec, port = _run(tmp_path, "token", script)
    (it,) = rec["items"]
    assert it["verdict"] == "SHIP" and it["patch_source"] == "rule:PY-ED25519-001", it["verdict"]
    assert it["attempts"] == 0                                  # no model patch attempt was spent
    ops = [c["op"] if isinstance(c, dict) else c for c in getattr(port, "calls", [])]
    assert "propose_patch" not in str(ops)
    leaves = [x for x in it["inference"] if x["op"] == "propose_patch"]
    assert leaves == [x for x in leaves if x["provider"] == "rule:PY-ED25519-001" and x["prompt_sha3"] is None]
    # The signed record verifies with the standalone verifier and commits the rule leaf.
    att = tmp_path / "out" / "tree" / ".aegis" / "attestations" / f"{w.id}.json"
    rec_json = json.loads(att.read_text())
    assert any(x.get("provider") == "rule:PY-ED25519-001" for x in rec_json["inference"])
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "aegis-verify.py"), "bundle", str(att),
                        "--trust", aegis_home["bundle"]], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout[-800:]


def test_no_template_for_the_shape_falls_through_unchanged(tmp_path):
    # wrapper is not shaped like the reference token service: the model path runs exactly as before.
    w, p = good_script("wrapper")
    (wi,) = items_for("wrapper")
    assert rule_first.candidate(os.path.join(FIX, "wrapper", "before"), wi,
                                {"findings": [{"pattern": "PY-ED25519-001", "role": "anchor"}]}) is None
    rec, _ = _run(tmp_path, "wrapper", [p])
    (it,) = rec["items"]
    assert it["patch_source"] == "model" and not any(t["state"] == "RULE_PROPOSED" for t in it["transitions"])


def test_rejected_template_falls_back_to_the_model(tmp_path):
    # An existing test pins the classical signature length: the template patch fails it, so Aegis falls back.
    src = tmp_path / "repo"
    shutil.copytree(os.path.join(FIX, "token", "before"), src)
    (src / "tests" / "test_len.py").write_text(
        "import os, sys\nsys.path.insert(0, os.path.join(os.path.dirname(__file__), '..'))\n"
        "from token_service import TokenService\n\n"
        "def test_signature_is_64_bytes():\n    assert len(TokenService().sign(b'm')) == 64\n")
    rec, _ = _run(tmp_path, "token", [], src=str(src))
    (it,) = rec["items"]
    states = [t["state"] for t in it["transitions"]]
    assert "RULE_PROPOSED" in states and "RULE_FELL_BACK" in states
    assert it["patch_source"] == "model" and it["attempts"] >= 1  # the model was asked after the fallback


def test_rule_first_is_off_by_default():
    o = Orchestrator(RecordedPort([]), SandboxRunner(backend="none"), allow_unsandboxed=True)
    assert o.rule_first is False


def test_candidate_needs_a_single_known_anchor_pattern():
    (wi,) = items_for("token")
    root = os.path.join(FIX, "token", "before")
    assert rule_first.candidate(root, wi, {"findings": []}) is None
    assert rule_first.candidate(root, wi, {"findings": [{"pattern": "PY-ED25519-001", "role": "anchor"},
                                                        {"pattern": "PY-X25519-001", "role": "anchor"}]}) is None
    c = rule_first.candidate(root, wi, {"findings": [{"pattern": "PY-ED25519-001", "role": "anchor"}]})
    assert c and set(c.files) == {"hybrid_signer.py", "token_service.py"} and c.new_dependencies[0]["name"] == "pqcrypto"
    d = rule_first.unified_diff(root, c.files)
    assert "--- /dev/null\n+++ b/hybrid_signer.py" in d and "--- a/token_service.py" in d
