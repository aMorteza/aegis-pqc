"""The Python seed examples given to the model must yield no equivalent mutants.

A model that copies a seed closely gets exactly these mutants from the gate. If one can't be
killed by any black-box test, the item HOLDs no matter how good the tests are, and
`aegis qualify` measures seed-copying rather than migration quality. So every mutant
derived from each seed must die against a black-box suite that uses only the public API.
"""
import difflib
import types

import pytest

from aegis.hybrid_template import HYBRID_SIGNER
from aegis.kex_template import HYBRID_KEX
from aegis.remediate import mutants as mutgen


def _load(src: str):
    mod = types.ModuleType("seed_under_test")
    exec(compile(src, "seed_under_test.py", "exec"), mod.__dict__)
    return mod


def _mutants(tmp_path, name, src):
    (tmp_path / name).write_text(src)
    diff = "".join(difflib.unified_diff([], src.splitlines(True), "/dev/null", f"b/{name}"))
    return mutgen.generate(str(tmp_path), diff)


def _rejects(fn) -> bool:
    try:
        return fn() is False
    except Exception:
        return True


def signer_suite(mod):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    s = mod.HybridSigner()
    for m in (b"", b"hello", bytes(range(256)) * 2):
        sig = s.sign(m)
        assert s.verify(m, sig) is True
        assert s.verify(m + b"x", sig) is False
        hdr = len(mod._HDR)
        for i in (0, hdr - 1, hdr, hdr + 1, hdr + 2, hdr + 2 + 63, hdr + 2 + 64, len(sig) - 1):
            bad = bytearray(sig); bad[i] ^= 1
            assert s.verify(m, bytes(bad)) is False, f"flip at {i} accepted"
        for n in (0, hdr, hdr + 1, hdr + 2, hdr + 2 + 10, hdr + 2 + 64, len(sig) - 1):
            assert s.verify(m, sig[:n]) is False, f"truncation to {n} accepted"
        assert s.verify(m, sig + b"\0") is False
        assert s.verify(m, b"X" * hdr + sig[hdr:]) is False
        assert s.verify(m, Ed25519PrivateKey.generate().sign(m)) is False
    from pqcrypto.sign import ml_dsa_65
    pk, sk = ml_dsa_65.keygen()
    for bad in (dict(ed_key=Ed25519PrivateKey.generate()), dict(ml_pk=pk), dict(ml_sk=sk)):
        with pytest.raises(ValueError):
            mod.HybridSigner(**bad)


def kex_suite(mod):
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
    from pqcrypto.kem import ml_kem_768
    bob = mod.HybridKeyExchange()
    alice = mod.HybridKeyExchange()
    t, k = alice.initiate(bob.public_material())
    assert bob.respond(t) == k and len(k) == 32
    hdr = len(mod._HDR)
    for i in (0, hdr - 1, hdr, hdr + 31, hdr + 32, len(t) - 1):
        bad = bytearray(t); bad[i] ^= 1
        assert _rejects(lambda: bob.respond(bytes(bad)) == k), f"flip at {i} kept the key"
    for n in (0, hdr, hdr + 31, hdr + 32, len(t) - 1):
        assert _rejects(lambda: bob.respond(t[:n]) == k), f"truncation to {n} kept the key"
    assert _rejects(lambda: bob.respond(t + b"\0") == k)
    assert _rejects(lambda: bob.respond(b"X" * hdr + t[hdr:]) == k)
    # The ML-KEM secret must feed the key: same X25519 key, other ML-KEM key -> other session key.
    x = X25519PrivateKey.generate()
    pk1, sk1 = ml_kem_768.keygen(); pk2, sk2 = ml_kem_768.keygen()
    r1 = mod.HybridKeyExchange(x_key=x, ml_pk=pk1, ml_sk=sk1)
    r2 = mod.HybridKeyExchange(x_key=x, ml_pk=pk2, ml_sk=sk2)
    t, k = alice.initiate(r1.public_material())
    assert r1.respond(t) == k and r2.respond(t) != k
    # ... and the X25519 secret too: same ML-KEM key, other X25519 key.
    r3 = mod.HybridKeyExchange(x_key=X25519PrivateKey.generate(), ml_pk=pk1, ml_sk=sk1)
    assert r3.respond(t) != k
    for bad in (dict(x_key=x), dict(ml_pk=pk1), dict(x_key=x, ml_sk=sk1)):
        with pytest.raises(ValueError):
            mod.HybridKeyExchange(**bad)


SEEDS = [("hybrid_signer.py", HYBRID_SIGNER, signer_suite), ("hybrid_kex.py", HYBRID_KEX, kex_suite)]


@pytest.mark.parametrize("name,src,suite", SEEDS, ids=["signer", "kex"])
def test_suite_passes_on_the_seed(name, src, suite):
    suite(_load(src))


@pytest.mark.parametrize("name,src,suite", SEEDS, ids=["signer", "kex"])
def test_every_seed_mutant_is_killable(tmp_path, name, src, suite):
    muts = _mutants(tmp_path, name, src)
    assert len(muts) >= 4
    survivors = []
    for m in muts:
        try:
            suite(_load(m.source))
        except (Exception, pytest.fail.Exception):  # pytest.raises failures are not Exceptions
            continue  # killed
        survivors.append(f"{m.operator} L{m.line}: {m.description}")
    assert not survivors, "equivalent mutants in the seed:\n" + "\n".join(survivors)
