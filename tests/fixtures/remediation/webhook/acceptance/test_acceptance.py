"""Hidden acceptance tests (run by `aegis qualify`, never shown to the model). Public API only."""
import base64, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from webhook import WebhookSigner

ML_DSA_65_SIG = 3309


def _with(h, sig):
    return dict(h, **{"X-Signature": base64.b64encode(sig).decode()})


def test_behaviour_preserved():
    s = WebhookSigner()
    h = s.headers(b"body", now=1_000)
    assert s.verify(b"body", h, now=1_000) and s.verify(b"body", h, now=1_200)
    assert not s.verify(b"body", h, now=2_000) and not s.verify(b"Body", h, now=1_000)
    assert not WebhookSigner().verify(b"body", h, now=1_000)


def test_carries_an_ml_dsa_65_signature():
    s = WebhookSigner()
    assert len(base64.b64decode(s.headers(b"m")["X-Signature"])) >= 64 + ML_DSA_65_SIG


def test_every_signature_byte_matters():
    s = WebhookSigner()
    h = s.headers(b"m", now=5)
    sig = base64.b64decode(h["X-Signature"])
    for i in sorted(set(range(0, len(sig), 53)) | {len(sig) - 1}):
        t = bytearray(sig); t[i] ^= 0x01
        assert not s.verify(b"m", _with(h, bytes(t)), now=5), f"flip at byte {i} accepted"
    assert not s.verify(b"m", _with(h, sig[:-1]), now=5) and not s.verify(b"m", _with(h, sig + b"\0"), now=5)
