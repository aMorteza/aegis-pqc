"""Qualification finding G: a patch calling a pqcrypto name that does not exist is sent back in the patch phase."""
import json

import pytest

from aegis import pqc_api
from test_remediate import WRAPPER_STRONG, good_script, make_test_proposal, run


@pytest.mark.parametrize("mod, names", [(f"pqcrypto.sign.{m}", pqc_api.SIGN_NAMES) for m in (
    "ml_dsa_44", "ml_dsa_65", "ml_dsa_87", "slh_dsa_sha2_128f")] + [(f"pqcrypto.kem.{m}", pqc_api.KEM_NAMES) for m in (
    "ml_kem_512", "ml_kem_768", "ml_kem_1024")])
def test_pinned_names_match_installed_module(mod, names):
    m = pytest.importorskip(mod)
    assert {a for a in dir(m) if not a.startswith("_")} == names


@pytest.mark.parametrize("src, bad", [
    ("from pqcrypto.sign import ml_dsa_65\npk, sk = ml_dsa_65.generate_keypair()\n", "generate_keypair"),
    ("from pqcrypto.sign import ml_dsa_65 as ml\nml.sign_message(b'', b'')\n", "sign_message"),
    ("import pqcrypto.sign.ml_dsa_65 as ml\nml.generate_keypair()\n", "generate_keypair"),
    ("from pqcrypto.sign.ml_dsa_65 import generate_keypair\n", "generate_keypair"),
    ("from pqcrypto.kem import ml_kem_768\nml_kem_768.encapsulate(b'')\n", "encapsulate"),
])
def test_flags_unknown_names(src, bad):
    assert [p[2] for p in pqc_api.problems(src)] == [bad]


@pytest.mark.parametrize("src", [
    "from pqcrypto.sign import ml_dsa_65\npk, sk = ml_dsa_65.keygen()\nml_dsa_65.verify(pk, b'', ml_dsa_65.sign(sk, b''))\n",
    "from pqcrypto.kem import ml_kem_768\nct, ss = ml_kem_768.encaps(ml_kem_768.keygen()[0])\n",
    "from pqcrypto.sign.ml_dsa_65 import keygen, sign, verify\n",
    "class ml_dsa_65:\n    pass\nml_dsa_65.generate_keypair()\n",  # not a pqcrypto import (openssl adapter shape)
    "from pqcrypto.sign import ml_dsa_87\nprint(ml_dsa_87.__name__, ml_dsa_87.SIGNATURE_SIZE)\n",
    "def broken(:\n",                                                     # syntax errors are left to the tests
])
def test_accepts_real_api_and_unrelated_code(src):
    assert pqc_api.problems(src) == []


def test_check_feedback_names_file_and_real_api(tmp_path):
    (tmp_path / "a.py").write_text("from pqcrypto.sign import ml_dsa_65\nml_dsa_65.generate_keypair()\n")
    (tmp_path / "b.txt").write_text("ml_dsa_65.generate_keypair()")
    fb = pqc_api.check(str(tmp_path), ["a.py", "b.txt", "gone.py"])
    assert "a.py:2" in fb and "generate_keypair" in fb and "keygen" in fb and "b.txt" not in fb
    assert pqc_api.check(str(tmp_path), ["b.txt"]) is None


def test_orchestrator_returns_unknown_name_as_patch_feedback(tmp_path):
    w, good = good_script("wrapper")
    broken = json.loads(json.dumps(good))
    broken["diff"] = good["diff"].replace("ml_dsa_65.keygen()", "ml_dsa_65.generate_keypair()")
    assert broken["diff"] != good["diff"]
    rec, port = run(tmp_path, "wrapper", [broken, good, make_test_proposal(w.id, WRAPPER_STRONG)], rollout="cutover")
    (it,) = rec["items"]
    assert it["verdict"] == "SHIP" and it["attempts"] == 2 and it["test_attempts"] == 1
    fb = port.calls[1]["user"]
    assert "does not define" in fb and "generate_keypair" in fb and "Existing tests failed" not in fb


# ---- finding H: a staged test request shows how to make a hybrid signature

def _test_req(rollout):
    from aegis.inference.port import CodeFile, TestRequest
    return TestRequest(work_item="wi-1", task="t", diff="d", files=(CodeFile("a.py", "x = 1\n"),),
                       test_command="pytest", rollout=rollout, policy="Ed25519 -> HYBRID-Ed25519-MLDSA65")


def test_staged_test_request_shows_helper_api_and_mldsa_calls():
    from aegis import rollout_helper
    from aegis.inference.port import render_user
    r = {"strategy": "staged", "helper_path": "pkg/aegis_pqc_rollout.py", "import_line": "from pkg import aegis_pqc_rollout as rollout"}
    user, _ = render_user("propose_tests", _test_req(r))
    assert "def sign(mode, payload, sign_classical, sign_pqc):" in user
    assert "def verify(mode, payload, signature, verify_classical, verify_pqc" in user
    assert "def peer_pqc_key(" in user and "PREFIX + struct.pack" in user
    assert rollout_helper.source().splitlines()[0] in user
    assert "ml_dsa_65.keygen()" in user and "generate_keypair" not in user
    patch_user, _ = render_user("propose_patch", _patch_req(r))
    assert "def sign(mode, payload" not in patch_user  # patch requests are unchanged


def test_cutover_test_request_render_is_unchanged():
    from aegis.inference.port import render_user
    user, _ = render_user("propose_tests", _test_req(None))
    assert user.split("\n\n")[:4] == ["Operation: propose_tests", "Work item: wi-1", "Task: t", "Test command: pytest"]
    assert "Rollout helper" not in user and "keygen" not in user and user.count("<data nonce=") == 2


def _patch_req(rollout):
    from aegis.inference.port import CodeFile, PatchRequest
    return PatchRequest(work_item="wi-1", task="t", policy="p", files=(CodeFile("a.py", "x = 1\n"),),
                        allowed_paths=("a.py",), allowed_dependencies=(), rollout=rollout)


@pytest.mark.parametrize("level, provider, has, lacks", [
    ("L3", "pqcrypto", ["ml_dsa_65.keygen()", "ML-DSA-65"], ["ml_dsa_87"]),
    ("L5", "pqcrypto", ["ml_dsa_87.keygen()", "ML-DSA-87"], ["ml_dsa_65", "ML-DSA-65"]),
    ("L3", "openssl", ["same library and calls as the code under test"], ["pqcrypto", "keygen"]),
])
def test_staged_test_api_follows_level_and_provider(level, provider, has, lacks):
    from aegis.inference.port import render_user, staged_test_api
    r = {"strategy": "staged", "helper_path": "h.py", "import_line": "import h as rollout",
         "test_api": staged_test_api(level, provider)}
    user, _ = render_user("propose_tests", _test_req(r))
    head = user.split("<data nonce=")[0]  # the note, before the helper source block
    assert all(h in head for h in has) and not any(x in head for x in lacks), head
