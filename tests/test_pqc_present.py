"""The scan says when a codebase already uses post-quantum algorithms, and the plan stops proposing to add them."""
from aegis.planner import plan
from aegis.scanner import scan_path

ED = ("from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n\n"
      "def sign(msg):\n    return Ed25519PrivateKey.generate().sign(msg)\n")
MLDSA = ("from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey\n\n"
         "def sign_pq(msg):\n    return MLDSA65PrivateKey.generate().sign(msg)\n")


def _tree(tmp_path, files):
    for rel, text in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return str(tmp_path)


def test_ml_dsa_in_code_is_reported(tmp_path):
    inv = scan_path(_tree(tmp_path, {"pkg/keys.py": ED + "\n" + MLDSA}))
    assert inv["pqc_present"] == {"algorithms": ["ML-DSA"], "files": ["pkg/keys.py"]}


def test_comments_and_tests_do_not_count(tmp_path):
    inv = scan_path(_tree(tmp_path, {"pkg/keys.py": ED + "# TODO: move to ML-KEM / ML-DSA\n",
                                     "tests/test_pq.py": MLDSA}))
    assert inv["pqc_present"] == {"algorithms": [], "files": []}


def test_kem_and_slh_dsa_names(tmp_path):
    inv = scan_path(_tree(tmp_path, {"a.py": "import oqs\nkem = oqs.KeyEncapsulation('ML-KEM-768')\n",
                                     "b.go": "package b\n\nimport \"github.com/x/sphincs\"\n\nvar _ = sphincs.New\n"}))
    assert inv["pqc_present"] == {"algorithms": ["ML-KEM", "SLH-DSA"], "files": ["a.py", "b.go"]}


def test_plan_step_says_pqc_is_already_there(tmp_path):
    pl = plan(scan_path(_tree(tmp_path, {"pkg/keys.py": ED + "\n" + MLDSA})))
    st = next(s for s in pl["steps"] if s["algorithm"] == "Ed25519")
    assert st["pqc_present_sites"] == st["sites"] and st["pqc_status"] == "present"
    assert "already" in st["pqc_note"] and "default" in st["pqc_note"]


def test_plan_step_without_pqc_is_unchanged(tmp_path):
    pl = plan(scan_path(_tree(tmp_path, {"pkg/keys.py": ED})))
    st = next(s for s in pl["steps"] if s["algorithm"] == "Ed25519")
    assert st["pqc_present_sites"] == 0 and "pqc_status" not in st and "pqc_note" not in st
