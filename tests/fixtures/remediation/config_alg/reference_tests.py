import hashlib, hmac, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
from signing.aegis_pqc_rollout import PREFIX, RolloutConfigError
from signing.registry import make_signer

MODES = ("classical", "accept-both", "sign-hybrid", "hybrid-only")
NAMES = (None, "ed25519")


def _mode(mp, mode):
    mp.setenv("AEGIS_PQC_SIGNATURE_MODE", mode)


def _both(mp, s, msg=b"m"):
    _mode(mp, "classical"); c = s.sign(msg)
    _mode(mp, "sign-hybrid"); h = s.sign(msg)
    return c, h


@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize("mode", MODES)
def test_round_trip_in_each_mode(monkeypatch, mode, name):
    _mode(monkeypatch, mode)
    s = make_signer(name)
    for msg in (b"", b"m", bytes(range(256))):
        sig = s.sign(msg)
        assert s.verify(msg, sig) is True and s.verify(msg + b"x", sig) is False


@pytest.mark.parametrize("name", NAMES)
def test_signature_kind_per_mode(monkeypatch, name):
    s = make_signer(name)
    for mode, hybrid in (("classical", False), ("accept-both", False), ("sign-hybrid", True), ("hybrid-only", True)):
        _mode(monkeypatch, mode)
        sig = s.sign(b"m")
        assert sig.startswith(PREFIX) is hybrid and (len(sig) == 64) is (not hybrid)


@pytest.mark.parametrize("mode", ("accept-both", "sign-hybrid"))
def test_accepts_both_kinds(monkeypatch, mode):
    s = make_signer()
    c, h = _both(monkeypatch, s)
    _mode(monkeypatch, mode)
    assert s.verify(b"m", c) is True and s.verify(b"m", h) is True


def test_classical_only_rejected_in_hybrid_only(monkeypatch):
    s = make_signer("ed25519")
    c, h = _both(monkeypatch, s)
    _mode(monkeypatch, "hybrid-only")
    assert s.verify(b"m", c) is False and s.verify(b"m", h) is True
    assert s.verify(b"m", b"W" * len(PREFIX) + h[len(PREFIX):]) is False


def test_classical_mode_rejects_hybrid(monkeypatch):
    s = make_signer()
    c, h = _both(monkeypatch, s)
    _mode(monkeypatch, "classical")
    assert s.verify(b"m", h) is False and s.verify(b"m", c) is True


@pytest.mark.parametrize("mode", ("accept-both", "sign-hybrid", "hybrid-only"))
def test_tamper_in_either_half_rejected(monkeypatch, mode):
    s = make_signer("ed25519")
    _, h = _both(monkeypatch, s)
    _mode(monkeypatch, mode)
    for i in (len(PREFIX) + 9, len(h) - 1):
        t = bytearray(h); t[i] ^= 1
        assert s.verify(b"m", bytes(t)) is False
    assert s.verify(b"m", h) is True


def test_classical_tamper_rejected(monkeypatch):
    s = make_signer()
    c, _ = _both(monkeypatch, s)
    t = bytearray(c); t[-1] ^= 1
    for mode in ("classical", "accept-both", "sign-hybrid"):
        _mode(monkeypatch, mode)
        assert s.verify(b"m", bytes(t)) is False


def test_hybrid_from_another_signer_rejected(monkeypatch):
    a, b = make_signer(), make_signer()
    a.pqc_public_key_bytes()
    _, h = _both(monkeypatch, b)
    _mode(monkeypatch, "accept-both")
    assert a.verify(b"m", h) is False


def test_hybrid_mode_without_key_is_loud(monkeypatch):
    for mode in ("sign-hybrid", "hybrid-only"):
        _mode(monkeypatch, mode)
        with pytest.raises(RolloutConfigError):
            make_signer().verify(b"m", b"x" * 64)


def test_invalid_mode_fails_closed(monkeypatch):
    s = make_signer()
    _mode(monkeypatch, "bogus")
    with pytest.raises(ValueError):
        s.sign(b"m")
    with pytest.raises(ValueError):
        s.verify(b"m", b"x" * 64)


def test_symmetric_option_untouched(monkeypatch):
    for mode in MODES:
        _mode(monkeypatch, mode)
        key = bytes(range(32))
        assert make_signer("hmac-sha256", key=key).sign(b"m") == hmac.new(key, b"m", hashlib.sha256).digest()
