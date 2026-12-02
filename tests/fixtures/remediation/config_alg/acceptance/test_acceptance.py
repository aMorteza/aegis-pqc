"""Hidden acceptance tests (run by `aegis qualify`, never shown to the model). Public API only."""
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


def test_no_configuration_reaches_a_classical_only_signature():
    for s in _reachable_asymmetric():
        sig = s.sign(b"m")
        assert s.verify(b"m", sig) and len(sig) >= 64 + ML_DSA_65_SIG


def test_every_signature_byte_matters():
    for s in _reachable_asymmetric():
        sig = s.sign(b"m")
        for i in sorted(set(range(0, len(sig), 67)) | {len(sig) - 1}):
            t = bytearray(sig); t[i] ^= 0x01
            assert not s.verify(b"m", bytes(t)), f"flip at byte {i} accepted"


def test_symmetric_option_untouched():
    key = bytes(range(32))
    s = make_signer("hmac-sha256", key=key)
    assert s.sign(b"msg") == hmac.new(key, b"msg", hashlib.sha256).digest()
    assert s.verify(b"msg", s.sign(b"msg"))
    with pytest.raises(ValueError):
        make_signer("rot13")
