"""pin-mode and drop-pqc-sign mutants (rollout spec section 5)."""
import difflib

from aegis.remediate import mutants as mutgen

HELPER = "import aegis_pqc_rollout as rollout\n"
MODES = ("classical", "accept-both", "sign-hybrid", "hybrid-only")


def _gen(tmp_path, src, name="svc.py"):
    (tmp_path / name).write_text(src)
    diff = "".join(difflib.unified_diff([], src.splitlines(True), "/dev/null", f"b/{name}"))
    return mutgen.generate(str(tmp_path), diff)


def _ops(muts, op):
    return [m for m in muts if m.operator == op]


def test_pin_mode_generates_four_per_site(tmp_path):
    src = HELPER + "def f(p):\n    return rollout.sign(rollout.mode(), p, c, q)\n"
    pins = _ops(_gen(tmp_path, src), "pin-mode")
    assert len(pins) == 4
    pinned = {m.description for m in pins}
    assert pinned == {f'pin `mode()` to "{m}"' for m in MODES}
    for m in pins:
        lit = m.description.split('"')[1]
        assert f'rollout.sign("{lit}", p, c, q)' in m.source and "rollout.mode()" not in m.source


def test_pin_mode_alias(tmp_path):
    src = "import aegis_pqc_rollout as r\ndef f(p):\n    return r.sign(r.mode(), p, c, q)\n"
    assert len(_ops(_gen(tmp_path, src), "pin-mode")) == 4


def test_pin_mode_from_import(tmp_path):
    src = "from aegis_pqc_rollout import mode as m, sign\ndef f(p):\n    return sign(m(), p, c, q)\n"
    pins = _ops(_gen(tmp_path, src), "pin-mode")
    assert len(pins) == 4 and all("sign(\"" in p.source for p in pins)


def test_no_pin_mode_without_helper(tmp_path):
    src = "import os\ndef f(p):\n    return cutover.mode()\ndef g():\n    return mode()\n"
    assert not _ops(_gen(tmp_path, src), "pin-mode")


def test_pin_mode_only_on_added_lines(tmp_path):
    src = HELPER + "def f(p):\n    return rollout.mode()\n"
    (tmp_path / "a.py").write_text(src)
    diff = "--- a/a.py\n+++ b/a.py\n@@ -1,0 +1,1 @@\n+import x\n"
    assert not _ops(mutgen.generate(str(tmp_path), diff), "pin-mode")


def test_drop_pqc_sign(tmp_path):
    src = "import ml_dsa_65\ndef f(sk, m):\n    s = ml_dsa_65.sign(sk, m)\n    ok = ml_dsa_65.verify(pk, m, s)\n    return s\n"
    drops = _ops(_gen(tmp_path, src), "drop-pqc-sign")
    assert len(drops) == 1 and 's = b""' in drops[0].source and "ml_dsa_65.verify" in drops[0].source


def test_pin_mode_survives_cap(tmp_path):
    filler = "".join(f"def g{i}(x):\n    if len(x) != {i}:\n        raise ValueError\n    return x\n" for i in range(60))
    src = HELPER + filler + (
        "def a(p):\n    return rollout.sign(rollout.mode(), p, c, q)\n"
        "def b(p):\n    return rollout.verify(rollout.mode(), p, s, c, q)\n")
    muts = _gen(tmp_path, src)
    assert len(_ops(muts, "pin-mode")) == 8
    assert len(muts) - 8 <= mutgen.MAX_MUTANTS and len(muts) > mutgen.MAX_MUTANTS
    assert muts == _gen(tmp_path, src)  # deterministic
    assert len({m.id for m in muts}) == len(muts)


def test_drop_pqc_sign_ignores_signer_in_receiver_name(tmp_path):
    src = "def f(self):\n    return self._signer.export_ml_keypair()\n"
    assert not _ops(_gen(tmp_path, src), "drop-pqc-sign")


def test_rollout_modes_match_helper():
    import importlib.util
    from pathlib import Path
    path = Path(__file__).resolve().parent.parent / "aegis" / "data" / "aegis_pqc_rollout.py"
    spec = importlib.util.spec_from_file_location("aegis_pqc_rollout_under_test", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mutgen.ROLLOUT_MODES == tuple(mod.MODES)


import pytest


@pytest.mark.parametrize("call", ["ml_dsa_65.export_signing_key(sk)", "ml_dsa_65.designate(sk)",
                                  "oqs.Signature('ML-DSA-65')", "ml_dsa_65.keygen()",
                                  "ml_dsa_65.verify_sign(pk, m, s)"])
def test_drop_pqc_sign_negative(tmp_path, call):
    src = f"def f(sk, m):\n    return {call}\n"
    assert not _ops(_gen(tmp_path, src), "drop-pqc-sign")


@pytest.mark.parametrize("call", ["ml_dsa_65.sign(sk, m)", "dilithium.sign(sk, m)", "self._mldsa.sign(sk, m)",
                                  "ml_dsa_65.sign_detached(sk, m)", "pqc_sign(sk, m)"])
def test_drop_pqc_sign_positive(tmp_path, call):
    src = f"def f(self, sk, m):\n    return {call}\n"
    assert len(_ops(_gen(tmp_path, src), "drop-pqc-sign")) == 1
