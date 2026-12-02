import base64, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from webhook import SIG_HDR, WebhookSigner


def _sig(h):
    return base64.b64decode(h["X-Signature"])


def _with(h, sig):
    return dict(h, **{"X-Signature": base64.b64encode(sig).decode()})


def test_equivalence_hybrid_roundtrip():
    s = WebhookSigner()
    for body in (b"", b"x", bytes(range(256))):
        h = s.headers(body, now=10)
        assert _sig(h).startswith(SIG_HDR) and s.verify(body, h, now=10)


def test_tamper_in_either_half_rejected():
    s = WebhookSigner()
    h = s.headers(b"m", now=10)
    sig = _sig(h)
    for i in (len(SIG_HDR) + 5, len(sig) - 1):
        t = bytearray(sig); t[i] ^= 1
        assert not s.verify(b"m", _with(h, bytes(t)), now=10)


def test_classical_only_and_wrong_header_rejected():
    s = WebhookSigner()
    h = s.headers(b"m", now=10)
    sig = _sig(h)
    assert not s.verify(b"m", _with(h, s._sk.sign(b"10.m")), now=10)
    assert not s.verify(b"m", _with(h, b"X" * len(SIG_HDR) + sig[len(SIG_HDR):]), now=10)
