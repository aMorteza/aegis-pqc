"""The standalone verifier runs with zero Aegis dependencies against the known-good / known-bad examples (P2 item 8)."""
import ast
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parent.parent
EX = ROOT / "examples" / "verify"
FP = (EX / "trusted-signer.txt").read_text().strip()
SCOPE = (EX / "scope-sha3.txt").read_text().strip()
STDLIB_OK = {"base64", "datetime", "hashlib", "json", "os", "sys"}


def _run(tmp_path, record, *args):
    """Copy only the verifier into an empty directory and run it isolated (-I): no Aegis on the path."""
    v = tmp_path / "aegis-verify.py"
    shutil.copy(ROOT / "tools" / "aegis-verify.py", v)
    r = subprocess.run([sys.executable, "-I", str(v), "bundle", str(record), *args], cwd=tmp_path,
                       capture_output=True, text=True, timeout=120)
    checks = json.loads(r.stdout[:r.stdout.rindex("}") + 1]) if "}" in r.stdout else {}
    return r.returncode, checks, r.stdout


def test_verifier_imports_only_stdlib_and_pqcrypto():
    tree = ast.parse((ROOT / "tools" / "aegis-verify.py").read_text())
    mods = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    mods |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
    assert mods - STDLIB_OK <= {"pqcrypto", "cryptography"} and "aegis" not in mods
    top = {a.name.split(".")[0] for n in tree.body if isinstance(n, ast.Import) for a in n.names}
    assert "cryptography" not in top and "pqcrypto" not in top  # imported lazily, inside the functions that need them


def test_known_good_verifies_standalone(tmp_path):
    code, checks, out = _run(tmp_path, EX / "good" / "aegis-run.json", "--trust", FP, "--require-scope", SCOPE)
    assert code == 0 and out.rstrip().endswith("VERIFIED"), out
    assert checks["verdict"] == "SHIP" and checks["signer_pinned"] and checks["scope_hash_matches"]


@pytest.mark.parametrize("name,check", [("edited-signed-field", "ml_dsa_65_signature_over_bundle"),
                                        ("edited-inventory", "inventory_hash_matches"),
                                        ("edited-scope-document", "scope_hash_matches"),
                                        ("unpinned-signer", "signer_pinned")])
def test_known_bad_fails_on_the_documented_check(tmp_path, name, check):
    code, checks, out = _run(tmp_path, EX / "bad" / f"{name}.json", "--trust", FP)
    assert code == 1 and out.rstrip().endswith("FAILED"), out
    assert checks.get(check) is False, checks
    assert f"`bad/{name}.json`" in (EX / "README.md").read_text() and f"`{check}`" in (EX / "README.md").read_text()


@pytest.mark.parametrize("args", [["--trust", "0" * 64], ["--trust", FP, "--require-scope", "f" * 64], []])
def test_good_bundle_fails_with_wrong_pin_wrong_scope_or_no_pin(tmp_path, args, monkeypatch):
    monkeypatch.delenv("AEGIS_TRUSTED_KEYS", raising=False)
    code, _, out = _run(tmp_path, EX / "good" / "aegis-run.json", *args)
    assert code != 0, out


def test_readme_documents_the_pins():
    text = (EX / "README.md").read_text()
    assert FP in text and SCOPE in text and "--require-scope" in text and "keygen --show" in text
