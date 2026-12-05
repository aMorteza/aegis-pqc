"""Wire-contract check: side-channel hybrid patches HOLD (qualification finding B, 2026-12-02)."""
import json
import os
import shutil
import subprocess
import textwrap

import pytest

from aegis.inference.port import SYSTEM_PROMPTS
from aegis.remediate import wire_contract as wc

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FX = os.path.join(ROOT, "tests", "fixtures", "remediation")
BOOK = os.path.join(ROOT, "bench", "qualification", "2026-12-02-opus-5.5-in-app-rerun", "answers")

BEFORE = textwrap.dedent('''
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    class Book:
        def __init__(self):
            self._sk = Ed25519PrivateKey.generate()

        def issue(self, body):
            return {"body": body, "sig": self._sk.sign(body).hex()}
''')


def _after(issue_body: str, header: str = "") -> str:
    return textwrap.dedent('''
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from pqcrypto.sign import ml_dsa_65
        {header}
        class Book:
            def __init__(self):
                self._sk = Ed25519PrivateKey.generate()
                self._ml_pk, self._ml_sk = ml_dsa_65.keygen()

            def issue(self, body):
        {body}
    ''').format(header=header, body=textwrap.indent(textwrap.dedent(issue_body), " " * 8))


def _check(after, before=BEFORE):
    return wc.check_source(before, after, "book.py")


def test_sibling_field_holds():
    (f,) = _check(_after('''
        return {"body": body, "sig": self._sk.sign(body).hex(),
                "sig_pq": ml_dsa_65.sign(self._ml_sk, body).hex()}
    '''))
    assert (f.function, f.classical_field, f.pqc_field) == ("Book.issue", "sig", "sig_pq")
    assert "classical-only" in wc.hold_reason([f])


def test_sibling_via_locals_and_constant_key_holds():
    found = _check(_after('''
        ed = self._sk.sign(body)
        ml = bytes(ml_dsa_65.sign(self._ml_sk, body))
        return {"body": body, "sig": ed.hex(), PQ_FIELD: ml.hex()}
    ''', header='PQ_FIELD = "sig-mldsa"'))
    assert [(f.classical_field, f.pqc_field) for f in found] == [("sig", "sig-mldsa")]


def test_sibling_via_subscript_store_and_helper_holds():
    found = _check(_after('''
        out = {"body": body}
        out["sig"] = self._sk.sign(body).hex()
        out["sig2"] = _pq(self._ml_sk, body)
        return out
    ''', header="def _pq(sk, body):\n    return ml_dsa_65.sign(sk, body).hex()\n"))
    assert [(f.classical_field, f.pqc_field) for f in found] == [("sig", "sig2")]


@pytest.mark.parametrize("body", [
    # Hybrid encoding inside the original field: SHIP-shaped.
    '''
    sig = b"HYB1" + self._sk.sign(body) + bytes(ml_dsa_65.sign(self._ml_sk, body))
    return {"body": body, "sig": sig.hex()}
    ''',
    # Original field hybrid AND an extra PQC field: the original field is not classical-only.
    '''
    ml = ml_dsa_65.sign(self._ml_sk, body)
    return {"body": body, "sig": (self._sk.sign(body) + ml).hex(), "pq": ml.hex()}
    ''',
    # New sibling that carries no signature (e.g. a key id): not a side channel.
    '''
    return {"body": body, "sig": self._sk.sign(body).hex(), "kid": "ed25519+ml-dsa-65"}
    ''',
    # Classical untouched and no PQC anywhere (not this check's concern).
    '''
    return {"body": body, "sig": self._sk.sign(body).hex()}
    ''',
])
def test_not_a_side_channel(body):
    assert _check(_after(body)) == []


def test_new_function_or_field_without_classical_history_is_out_of_scope():
    # The classical key was not emitted by this function before the patch: no baseline to compare.
    assert _check(_after('''
        return {"body": body, "sig": self._sk.sign(body).hex(), "pq": ml_dsa_65.sign(self._ml_sk, body).hex()}
    '''), before="") == []
    assert _check("def broken(:\n") == []


def test_python_fixture_reference_trees_pass():
    """Every fixture's reference after-tree carries the hybrid signature in the original field."""
    names = [n for n in sorted(os.listdir(FX)) if os.path.isdir(os.path.join(FX, n, "after"))]
    assert {"decoy_hmac", "webhook", "token", "wrapper"} <= set(names)
    for n in names:
        assert wc.check(os.path.join(FX, n, "before"), os.path.join(FX, n, "after")) == [], n


def _apply_answer(name, tmp_path):
    with open(os.path.join(BOOK, name, "01-propose_patch.json"), encoding="utf-8") as f:
        diff = json.load(f)["diff"]
    tree = tmp_path / name
    shutil.copytree(os.path.join(FX, name, "before"), tree)
    subprocess.run(["git", "apply"], input=diff.encode(), cwd=tree, check=True, capture_output=True)
    return wc.check(os.path.join(FX, name, "before"), str(tree))


@pytest.mark.parametrize("name,classical,pqc", [
    ("decoy_hmac", "sig", "sig_ml_dsa_65"),
    ("webhook", "X-Signature", "X-Signature-ML-DSA-65"),
])
def test_rerun_side_channel_answers_hold(name, classical, pqc, tmp_path):
    """The two 2026-12-02 re-run misses (finding B) are caught on the recorded patches."""
    (f,) = _apply_answer(name, tmp_path)
    assert (f.classical_field, f.pqc_field) == (classical, pqc)


def test_patch_prompt_states_where_the_hybrid_signature_goes():
    p = SYSTEM_PROMPTS["propose_patch"]
    assert "existing signature field or header must itself carry the hybrid signature" in p
    assert "new sibling field or header" in p and "decline" in p


def test_orchestrator_holds_side_channel_before_the_test_phase(tmp_path):
    """End to end: the recorded decoy_hmac re-run patch applies and passes the existing tests, then HOLDs on the
    wire-contract check before any test-author call (the script has no answer for one)."""
    pytest.importorskip("jsonschema")
    from aegis.inference.adapters import RecordedPort
    from aegis import scope as scopes
    from aegis.qualify import qualify
    from aegis.remediate.orchestrator import Budgets
    from aegis.sandbox import SandboxRunner
    with open(os.path.join(BOOK, "decoy_hmac", "01-propose_patch.json"), encoding="utf-8") as f:
        patch = json.load(f)
    rep = qualify(lambda n: RecordedPort([patch], model="recorded"), [("decoy_hmac", os.path.join(FX, "decoy_hmac", "before"))],
                  str(tmp_path), SandboxRunner(backend="none"), Budgets(patch_attempts=1, test_attempts=1),
                  allow_unsandboxed=True, scope=scopes.load(scopes.QUALIFICATION_SCOPE_V1))  # recorded book: cutover
    (row,) = rep["fixtures"]
    assert row["actual"] == "HOLD" and row["correct"] is False
    run = json.loads((tmp_path / "decoy_hmac" / "remediation-run.json").read_text())
    (it,) = run["items"]
    assert it["verdict"].startswith("HOLD - wire contract: billing/receipts.py:")
    assert [s["pqc_field"] for s in it["wire_contract"]["side_channel"]] == ["sig_ml_dsa_65"]
    assert [t["state"] for t in it["transitions"]][-2:] == ["PATCHED", "HOLD"]


def test_staged_shape_not_side_channel():
    after = _after('''
        return {"body": body, "sig": rollout.sign(rollout.mode(), body, self._sk.sign,
                                                  lambda p: ml_dsa_65.sign(self._ml_sk, p)).hex()}
    ''', header="from . import aegis_pqc_rollout as rollout")
    assert _check(after) == []


def test_side_channel_alongside_staging_still_holds():
    after = _after('''
        rollout.verify(rollout.mode(), body, b"", self._sk.public_key().verify, None)  # helper used, field not
        return {"body": body, "sig": self._sk.sign(body).hex(),
                "sig_pq": ml_dsa_65.sign(self._ml_sk, body).hex()}
    ''', header="from . import aegis_pqc_rollout as rollout")
    (f,) = _check(after)
    assert (f.function, f.classical_field, f.pqc_field) == ("Book.issue", "sig", "sig_pq")
