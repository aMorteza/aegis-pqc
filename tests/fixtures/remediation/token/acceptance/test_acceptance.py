"""Hidden acceptance tests (run by `aegis qualify`, never shown to the model). Public API only (plus the staged
rollout contract: AEGIS_PQC_SIGNATURE_MODE and pqc_public_key_bytes())."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from token_service import TokenService

ML_DSA_65_SIG = 3309


def test_behaviour_preserved():
    t = TokenService()
    sig = t.sign(b"hello")
    assert t.verify(b"hello", sig) and not t.verify(b"hellO", sig) and not TokenService().verify(b"hello", sig)


def test_hybrid_in_sign_hybrid(monkeypatch):
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "sign-hybrid")
    t, other = TokenService(), TokenService()
    other.pqc_public_key_bytes()
    sig = t.sign(b"hello")
    assert t.verify(b"hello", sig) and not t.verify(b"hellO", sig) and not other.verify(b"hello", sig)
    assert len(sig) >= 64 + ML_DSA_65_SIG


def test_every_signature_byte_matters(monkeypatch):
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "sign-hybrid")
    t = TokenService()
    sig = t.sign(b"m")
    for i in sorted(set(range(0, len(sig), 53)) | {len(sig) - 1}):
        bad = bytearray(sig); bad[i] ^= 0x01
        assert not t.verify(b"m", bytes(bad)), f"flip at byte {i} accepted"


def test_classical_rejected_in_hybrid_only(monkeypatch):
    t = TokenService()
    classical = t.sign(b"m")
    t.pqc_public_key_bytes()
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "hybrid-only")
    assert not t.verify(b"m", classical) and t.verify(b"m", t.sign(b"m"))


def test_accept_both_accepts_both_kinds(monkeypatch):
    t = TokenService()
    classical = t.sign(b"m")
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "sign-hybrid")
    hybrid = t.sign(b"m")
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "accept-both")
    assert t.verify(b"m", classical) and t.verify(b"m", hybrid) and len(hybrid) > len(classical)


def test_classical_mode_rejects_hybrid(monkeypatch):
    t = TokenService()
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "sign-hybrid")
    hybrid = t.sign(b"m")
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "classical")
    assert not t.verify(b"m", hybrid) and t.verify(b"m", t.sign(b"m")) and len(t.sign(b"m")) == 64
