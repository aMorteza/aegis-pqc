import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from auth.aegis_pqc_rollout import PREFIX, RolloutConfigError
from auth.keystore import KeyStore
from auth.signer import Signer
import service

MODES = ("classical", "accept-both", "sign-hybrid", "hybrid-only")


def _mode(mp, mode):
    mp.setenv("AEGIS_PQC_SIGNATURE_MODE", mode)


def make(tmp_path):
    store = KeyStore(str(tmp_path / "k.json"))
    return store, Signer(store)


def _both(mp, s, m=b"m"):
    _mode(mp, "classical"); c = s.sign(m)
    _mode(mp, "sign-hybrid"); h = s.sign(m)
    return c, h


@pytest.mark.parametrize("mode", MODES)
def test_round_trip_in_each_mode_and_restart(monkeypatch, tmp_path, mode):
    _mode(monkeypatch, mode)
    store, s = make(tmp_path)
    for m in (b"", b"x", bytes(range(256))):
        sig = s.sign(m)
        assert s.verify(m, sig) is True and Signer(store).verify(m, sig) is True and s.verify(m + b"x", sig) is False
    tok = service.issue(s, {"sub": "alice"})
    assert service.check(Signer(store), tok) == {"sub": "alice"}


def test_signature_kind_per_mode(monkeypatch, tmp_path):
    _, s = make(tmp_path)
    for mode, hybrid in (("classical", False), ("accept-both", False), ("sign-hybrid", True), ("hybrid-only", True)):
        _mode(monkeypatch, mode)
        sig = s.sign(b"m")
        assert sig.startswith(PREFIX) is hybrid and (len(sig) == 64) is (not hybrid)


@pytest.mark.parametrize("mode", ("accept-both", "sign-hybrid"))
def test_accepts_both_kinds(monkeypatch, tmp_path, mode):
    store, s = make(tmp_path)
    c, h = _both(monkeypatch, s)
    _mode(monkeypatch, mode)
    r = Signer(store)
    assert r.verify(b"m", c) is True and r.verify(b"m", h) is True


def test_classical_only_signature_rejected_in_hybrid_only(monkeypatch, tmp_path):
    store, s = make(tmp_path)
    c, h = _both(monkeypatch, s)
    _mode(monkeypatch, "hybrid-only")
    classical = Ed25519PrivateKey.from_private_bytes(store.get("request-signing")).sign(b"m")
    r = Signer(store)
    assert r.verify(b"m", c) is False and r.verify(b"m", classical) is False and r.verify(b"m", h) is True
    assert r.verify(b"m", b"X" * len(PREFIX) + h[len(PREFIX):]) is False


def test_classical_mode_rejects_hybrid(monkeypatch, tmp_path):
    _, s = make(tmp_path)
    c, h = _both(monkeypatch, s)
    _mode(monkeypatch, "classical")
    assert s.verify(b"m", h) is False and s.verify(b"m", c) is True


@pytest.mark.parametrize("mode", ("accept-both", "sign-hybrid", "hybrid-only"))
def test_tamper_in_either_half_rejected(monkeypatch, tmp_path, mode):
    _, s = make(tmp_path)
    _, h = _both(monkeypatch, s)
    _mode(monkeypatch, mode)
    for i in (len(PREFIX) + 3, len(h) - 1):
        t = bytearray(h); t[i] ^= 1
        assert s.verify(b"m", bytes(t)) is False
    assert s.verify(b"m", h) is True


def test_classical_tamper_rejected(monkeypatch, tmp_path):
    _, s = make(tmp_path)
    c, _ = _both(monkeypatch, s)
    t = bytearray(c); t[-1] ^= 1
    for mode in ("classical", "accept-both", "sign-hybrid"):
        _mode(monkeypatch, mode)
        assert s.verify(b"m", bytes(t)) is False


def test_hybrid_from_another_key_rejected(monkeypatch, tmp_path):
    (tmp_path / "a").mkdir(); (tmp_path / "b").mkdir()
    _, a = make(tmp_path / "a")
    _, b = make(tmp_path / "b")
    a.pqc_public_key_bytes()
    _, h = _both(monkeypatch, b)
    _mode(monkeypatch, "accept-both")
    assert a.verify(b"m", h) is False


def test_ml_key_lazy_and_persisted_in_the_same_store(monkeypatch, tmp_path):
    store, s = make(tmp_path)
    ed = store.get("request-signing")
    for mode in ("classical", "accept-both"):
        _mode(monkeypatch, mode)
        s.verify(b"m", s.sign(b"m"))
        assert store.get("request-signing.ml-dsa-65.sk") is None
    _mode(monkeypatch, "sign-hybrid")
    first = Signer(store).sign(b"m")
    second = Signer(store).sign(b"m")
    assert store.get("request-signing.ml-dsa-65.sk") is not None and store.get("request-signing") == ed
    _mode(monkeypatch, "hybrid-only")
    assert Signer(store).verify(b"m", first) is True and Signer(store).verify(b"m", second) is True
    assert Signer(store).pqc_public_key_bytes() == store.get("request-signing.ml-dsa-65.pk")


def test_hybrid_mode_without_key_is_loud(monkeypatch, tmp_path):
    store, _ = make(tmp_path)
    for mode in ("sign-hybrid", "hybrid-only"):
        _mode(monkeypatch, mode)
        with pytest.raises(RolloutConfigError):
            Signer(store).verify(b"m", b"x" * 64)
    assert store.get("request-signing.ml-dsa-65.sk") is None


def test_invalid_mode_fails_closed(monkeypatch, tmp_path):
    _, s = make(tmp_path)
    _mode(monkeypatch, "bogus")
    with pytest.raises(ValueError):
        s.sign(b"m")
    with pytest.raises(ValueError):
        s.verify(b"m", b"x" * 64)
