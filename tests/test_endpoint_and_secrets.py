"""endpoint_host in signed inference provenance, and API keys never reaching any output."""
import json
import os
import subprocess
import sys

from aegis import scope as scopes
from aegis.cli import main as cli_main
from aegis.inference.adapters import OpenAICompatPort
from aegis.inference.port import safe_host
from aegis.remediate.orchestrator import Budgets, Orchestrator
from aegis.sandbox import SandboxRunner
from test_remediate import FIX, PR_DESC, WRAPPER_STRONG, good_script, make_test_proposal

ROOT = os.path.join(os.path.dirname(__file__), "..")
SECRETS = ("sk-test-OPENAI-SECRET-123", "sk-ant-ANTHROPIC-SECRET-456", "s3cr3tpw", "QUERY-SECRET-789")


def test_safe_host_drops_everything_but_the_hostname():
    assert safe_host("https://user:s3cr3tpw@LLM.Internal.example:8443/v1?token=x#f") == "llm.internal.example"
    assert safe_host("api.anthropic.com") == "api.anthropic.com"
    assert safe_host(None) is None and safe_host("") is None


def test_api_keys_never_reach_outputs_and_leaf_has_host_only(tmp_path, monkeypatch, aegis_home):
    monkeypatch.setenv("AEGIS_OPENAI_COMPAT_API_KEY", SECRETS[0])
    monkeypatch.setenv("ANTHROPIC_API_KEY", SECRETS[1])
    w, patch = good_script("wrapper")
    answers = iter([patch, make_test_proposal(w.id, WRAPPER_STRONG), PR_DESC])
    seen = []

    def transport(url, headers, body, timeout):
        seen.append((url, headers))
        return {"model": "m-answered", "choices": [{"finish_reason": "stop",
                                                    "message": {"content": json.dumps(next(answers))}}]}
    port = OpenAICompatPort(f"https://user:{SECRETS[2]}@llm.internal.example:8443/v1?token={SECRETS[3]}", "m",
                            transport=transport)
    o = Orchestrator(port, SandboxRunner(backend="none"), Budgets(), allow_unsandboxed=True,
                     scope=scopes.load(scopes.QUALIFICATION_SCOPE_V1))  # wrapper/after answers are cutover-shaped
    out = tmp_path / "out"
    rec = o.run(os.path.join(FIX, "wrapper", "before"), str(out))
    (it,) = rec["items"]
    assert it["verdict"] == "SHIP", it["verdict"]
    assert seen and seen[0][1]["Authorization"] == f"Bearer {SECRETS[0]}"  # the key was really in play
    assert {leaf.get("endpoint_host") for leaf in it["inference"]} == {"llm.internal.example"}

    # Every output a partner might share: run record, signed attestation record, scan REPORT.md and SARIF.
    att = out / "tree" / ".aegis" / "attestations" / f"{w.id}.json"
    assert cli_main(["scan", str(out / "tree"), "--out", str(tmp_path / "report")]) == 0
    blobs = {p.name: p.read_text() for p in (out / "remediation-run.json", att, tmp_path / "report" / "REPORT.md",
                                             tmp_path / "report" / "aegis.sarif")}
    for name, text in blobs.items():
        for s in SECRETS:
            assert s not in text, f"{s} leaked into {name}"
    # The signed record (with endpoint_host in its leaves) verifies offline with the standalone verifier.
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "aegis-verify.py"), "bundle", str(att),
                        "--trust", aegis_home["bundle"]], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout[-800:]
    assert json.loads(att.read_text())["inference"][0]["endpoint_host"] == "llm.internal.example"


def test_recorded_leaves_are_unchanged():
    from aegis.inference.port import InferenceMeta
    m = InferenceMeta(op="propose_patch", provider="recorded", model_requested="r", model_answered="r", schema_id="s",
                      prompt_sha3="p", response_sha3="q")
    assert "endpoint_host" not in m.leaf("wi-1")
