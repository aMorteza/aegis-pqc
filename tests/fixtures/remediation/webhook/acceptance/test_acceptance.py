"""Hidden acceptance tests (run by `aegis qualify`, never shown to the model). Public API only (plus the staged
rollout contract: AEGIS_PQC_SIGNATURE_MODE and pqc_public_key_bytes())."""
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


def test_carries_an_ml_dsa_65_signature_in_sign_hybrid(monkeypatch):
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "sign-hybrid")
    assert len(base64.b64decode(WebhookSigner().headers(b"m")["X-Signature"])) >= 64 + ML_DSA_65_SIG


def test_every_signature_byte_matters(monkeypatch):
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "sign-hybrid")
    s = WebhookSigner()
    h = s.headers(b"m", now=5)
    sig = base64.b64decode(h["X-Signature"])
    for i in sorted(set(range(0, len(sig), 53)) | {len(sig) - 1}):
        t = bytearray(sig); t[i] ^= 0x01
        assert not s.verify(b"m", _with(h, bytes(t)), now=5), f"flip at byte {i} accepted"
    assert not s.verify(b"m", _with(h, sig[:-1]), now=5) and not s.verify(b"m", _with(h, sig + b"\0"), now=5)


def test_classical_rejected_in_hybrid_only(monkeypatch):
    s = WebhookSigner()
    s.pqc_public_key_bytes()
    classical = s.headers(b"m", now=5)
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "hybrid-only")
    assert not s.verify(b"m", classical, now=5)
    assert s.verify(b"m", s.headers(b"m", now=5), now=5)


def test_accept_both_accepts_both_kinds(monkeypatch):
    s = WebhookSigner()
    classical = s.headers(b"m", now=5)
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "sign-hybrid")
    hybrid = s.headers(b"m", now=5)
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "accept-both")
    assert s.verify(b"m", classical, now=5) and s.verify(b"m", hybrid, now=5)
    assert len(base64.b64decode(hybrid["X-Signature"])) > len(base64.b64decode(classical["X-Signature"]))
