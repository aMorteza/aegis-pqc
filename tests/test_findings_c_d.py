"""Qualification findings C (patch-apply feedback) and D (unsigned-bundle reason)."""
import builtins

import pytest

from aegis import attest
from aegis.remediate import patch as patcher

SRC = "import os\n\n\ndef sign(k, m):\n    return k.sign(m)\n\n\ndef verify(k, m, s):\n    return k.verify(s, m)\n"


@pytest.fixture
def tree(tmp_path):
    (tmp_path / "svc.py").write_text(SRC)
    return tmp_path


def _apply(diff, tree):
    return patcher._git_apply(diff, str(tree), check_only=True)


def test_wrong_line_numbers_with_exact_context_still_apply(tree):
    diff = ("--- a/svc.py\n+++ b/svc.py\n@@ -20,3 +20,3 @@\n def verify(k, m, s):\n-    return k.verify(s, m)\n"
            "+    return k.verify(s, m) and True\n")
    assert _apply(diff, tree) == []  # git relocates an exact hunk


def test_diagnosis_points_to_the_real_location(tree):
    diff = ("--- a/svc.py\n+++ b/svc.py\n@@ -20,2 +20,2 @@\n def sign(k, m):\n-    return k.sign(m)\n"
            "+    return k.sign(m) + b''\n")
    (fb,) = patcher.diagnose_apply_failure(diff, str(tree), "error: patch failed: svc.py:20\n")
    assert "match the file at line 4, not 20" in fb and "without trailing context" in fb


def test_mismatched_context_shows_expected_and_actual(tree):
    diff = ("--- a/svc.py\n+++ b/svc.py\n@@ -4,2 +4,2 @@\n def sign(key, msg):\n-    return k.sign(m)\n"
            "+    return k.sign(m) + b''\n")
    fb = _apply(diff, tree)[-1]
    assert "line 4 differs" in fb and "'def sign(key, msg):'" in fb and "'def sign(k, m):'" in fb
    assert "    4 | def sign(k, m):" in fb


def test_missing_trailing_context_is_called_out(tree):
    diff = "--- a/svc.py\n+++ b/svc.py\n@@ -5,1 +5,1 @@\n-    return k.sign(x)\n+    return k.sign(m) + b''\n"
    fb = _apply(diff, tree)[-1]
    assert "without trailing context" in fb and "without leading context" in fb


def test_miscounted_header_applies_with_recount(tree):
    # header claims 9 old lines; the body is an exact 3-line hunk
    diff = ("--- a/svc.py\n+++ b/svc.py\n@@ -4,9 +4,9 @@\n def sign(k, m):\n-    return k.sign(m)\n"
            "+    return k.sign(m) + b''\n \n")
    assert _apply(diff, tree) == []


def test_feedback_reaches_the_model_via_apply_result(tree):
    diff = "--- a/svc.py\n+++ b/svc.py\n@@ -5,1 +5,1 @@\n-    return k.sign(x)\n+    return 1\n"
    res = patcher.ApplyResult(False, _apply(diff, tree))
    assert "Patch rejected" in res.feedback() and "differs" in res.feedback()


@pytest.mark.parametrize("exc, status, hint", [
    (ImportError("No module named 'pqcrypto'", name="pqcrypto"), "pqcrypto is not installed", "pip install pqcrypto"),
    (ImportError("x", name="boto3.session"), "boto3 is not installed", "boto3"),
    (type("KeyMissing", (Exception,), {})(), "no signing key", "keygen"),
    (RuntimeError("boom /secret/path"), "signing failed (RuntimeError)", "RuntimeError"),
])
def test_unsigned_reason_names_the_real_fix(exc, status, hint, monkeypatch):
    monkeypatch.delenv("AEGIS_SIGNER", raising=False)
    s, h = attest.unsigned_reason(exc)
    assert status in s and hint in h and "/secret" not in s + h


def test_kms_failure_reason(monkeypatch):
    monkeypatch.setenv("AEGIS_SIGNER", "kms")
    s, h = attest.unsigned_reason(ValueError("x"))
    assert s == "KMS signing failed (ValueError)" and "AEGIS_KMS_KEY_ID" in h


def test_missing_pqcrypto_holds_with_the_right_hint(monkeypatch):
    real = builtins.__import__

    def fake(name, *a, **k):
        if name.startswith("pqcrypto"):
            raise ImportError("No module named 'pqcrypto'", name="pqcrypto")
        return real(name, *a, **k)
    monkeypatch.setattr(builtins, "__import__", fake)
    b = attest.bundle({"findings": []}, {"steps": []}, {"passed": True, "killed": 1, "total_mutants": 1})
    assert b["verdict"] == "HOLD - bundle unsigned (install pqcrypto: `pip install pqcrypto`)"
    assert b["signature"]["status"].startswith("UNSIGNED - pqcrypto is not installed")
