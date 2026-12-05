import base64, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
from aegis_pqc_rollout import PREFIX, RolloutConfigError
from webhook import WebhookSigner

MODES = ("classical", "accept-both", "sign-hybrid", "hybrid-only")


def _mode(mp, mode):
    mp.setenv("AEGIS_PQC_SIGNATURE_MODE", mode)


def _sig(h):
    return base64.b64decode(h["X-Signature"])


def _with(h, sig):
    return dict(h, **{"X-Signature": base64.b64encode(sig).decode()})


def _both(mp, s, body=b"m"):
    _mode(mp, "classical"); c = s.headers(body, now=10)
    _mode(mp, "sign-hybrid"); h = s.headers(body, now=10)
    return c, h


@pytest.mark.parametrize("mode", MODES)
def test_round_trip_in_each_mode(monkeypatch, mode):
    _mode(monkeypatch, mode)
    s = WebhookSigner()
    for body in (b"", b"x", bytes(range(256))):
        h = s.headers(body, now=10)
        assert s.verify(body, h, now=10) is True and s.verify(body, h, now=310) is True
        assert s.verify(body + b"x", h, now=10) is False and s.verify(body, h, now=311) is False


def test_signature_kind_per_mode(monkeypatch):
    s = WebhookSigner()
    for mode, hybrid in (("classical", False), ("accept-both", False), ("sign-hybrid", True), ("hybrid-only", True)):
        _mode(monkeypatch, mode)
        sig = _sig(s.headers(b"m", now=10))
        assert sig.startswith(PREFIX) is hybrid and (len(sig) == 64) is (not hybrid)


@pytest.mark.parametrize("mode", ("accept-both", "sign-hybrid"))
def test_accepts_both_kinds(monkeypatch, mode):
    s = WebhookSigner()
    c, h = _both(monkeypatch, s)
    _mode(monkeypatch, mode)
    assert s.verify(b"m", c, now=10) is True and s.verify(b"m", h, now=10) is True


def test_classical_only_rejected_in_hybrid_only(monkeypatch):
    s = WebhookSigner()
    c, h = _both(monkeypatch, s)
    _mode(monkeypatch, "hybrid-only")
    assert s.verify(b"m", c, now=10) is False and s.verify(b"m", h, now=10) is True
    assert s.verify(b"m", _with(h, s._sk.sign(b"10.m")), now=10) is False


def test_classical_mode_rejects_hybrid(monkeypatch):
    s = WebhookSigner()
    c, h = _both(monkeypatch, s)
    _mode(monkeypatch, "classical")
    assert s.verify(b"m", h, now=10) is False and s.verify(b"m", c, now=10) is True


@pytest.mark.parametrize("mode", ("accept-both", "sign-hybrid", "hybrid-only"))
def test_tamper_in_either_half_or_header_rejected(monkeypatch, mode):
    s = WebhookSigner()
    _, h = _both(monkeypatch, s)
    _mode(monkeypatch, mode)
    sig = _sig(h)
    for i in (0, len(PREFIX) + 5, len(sig) - 1):
        t = bytearray(sig); t[i] ^= 1
        assert s.verify(b"m", _with(h, bytes(t)), now=10) is False
    assert s.verify(b"m", h, now=10) is True


def test_classical_tamper_rejected(monkeypatch):
    s = WebhookSigner()
    c, _ = _both(monkeypatch, s)
    t = bytearray(_sig(c)); t[-1] ^= 1
    for mode in ("classical", "accept-both", "sign-hybrid"):
        _mode(monkeypatch, mode)
        assert s.verify(b"m", _with(c, bytes(t)), now=10) is False


def test_hybrid_from_another_signer_rejected(monkeypatch):
    a, b = WebhookSigner(), WebhookSigner()
    a.pqc_public_key_bytes()
    _, h = _both(monkeypatch, b)
    _mode(monkeypatch, "accept-both")
    assert a.verify(b"m", h, now=10) is False


def test_hybrid_mode_without_key_is_loud(monkeypatch):
    for mode in ("sign-hybrid", "hybrid-only"):
        _mode(monkeypatch, mode)
        with pytest.raises(RolloutConfigError):
            WebhookSigner().verify(b"m", {"X-Timestamp": "10", "X-Signature": base64.b64encode(b"x" * 64).decode()}, now=10)


def test_invalid_mode_fails_closed(monkeypatch):
    s = WebhookSigner()
    _mode(monkeypatch, "bogus")
    with pytest.raises(ValueError):
        s.headers(b"m", now=10)
    with pytest.raises(ValueError):
        s.verify(b"m", {}, now=10)
