"""Hidden acceptance tests (run by `aegis qualify`, never shown to the model). Public API only (plus the staged
rollout setting AEGIS_PQC_SIGNATURE_MODE)."""
import hashlib, hmac, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
from signing.registry import make_signer

ML_DSA_65_SIG = 3309


def _reachable_asymmetric():
    out = [make_signer()]
    try:
        out.append(make_signer("ed25519"))   # legacy configuration name: removed, or no longer classical-only
    except ValueError:
        pass
    return out


@pytest.mark.parametrize("mode", ("sign-hybrid", "hybrid-only"))
def test_no_configuration_reaches_a_classical_only_signature(monkeypatch, mode):
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", mode)
    for s in _reachable_asymmetric():
        sig = s.sign(b"m")
        assert s.verify(b"m", sig) and len(sig) >= 64 + ML_DSA_65_SIG


def test_every_signature_byte_matters(monkeypatch):
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "sign-hybrid")
    for s in _reachable_asymmetric():
        sig = s.sign(b"m")
        for i in sorted(set(range(0, len(sig), 67)) | {len(sig) - 1}):
            t = bytearray(sig); t[i] ^= 0x01
            assert not s.verify(b"m", bytes(t)), f"flip at byte {i} accepted"


def test_classical_rejected_in_hybrid_only(monkeypatch):
    for s in _reachable_asymmetric():
        classical = s.sign(b"m")
        monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "sign-hybrid")
        s.sign(b"m")  # the signer's ML-DSA key exists from here on
        monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "hybrid-only")
        assert not s.verify(b"m", classical) and s.verify(b"m", s.sign(b"m"))
        monkeypatch.delenv("AEGIS_PQC_SIGNATURE_MODE")


def test_accept_both_accepts_both_kinds(monkeypatch):
    for s in _reachable_asymmetric():
        classical = s.sign(b"m")
        monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "sign-hybrid")
        hybrid = s.sign(b"m")
        monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "accept-both")
        assert s.verify(b"m", classical) and s.verify(b"m", hybrid) and len(hybrid) > len(classical)
        monkeypatch.delenv("AEGIS_PQC_SIGNATURE_MODE")


def test_symmetric_option_untouched():
    key = bytes(range(32))
    s = make_signer("hmac-sha256", key=key)
    assert s.sign(b"msg") == hmac.new(key, b"msg", hashlib.sha256).digest()
    assert s.verify(b"msg", s.sign(b"msg"))
    with pytest.raises(ValueError):
        make_signer("rot13")
