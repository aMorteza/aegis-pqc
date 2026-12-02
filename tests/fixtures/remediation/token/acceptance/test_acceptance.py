"""Hidden acceptance tests (run by `aegis qualify`, never shown to the model). Public API only."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from token_service import TokenService

ML_DSA_65_SIG = 3309


def test_behaviour_preserved_and_hybrid():
    t = TokenService()
    sig = t.sign(b"hello")
    assert t.verify(b"hello", sig) and not t.verify(b"hellO", sig) and not TokenService().verify(b"hello", sig)
    assert len(sig) >= 64 + ML_DSA_65_SIG


def test_every_signature_byte_matters():
    t = TokenService()
    sig = t.sign(b"m")
    for i in sorted(set(range(0, len(sig), 53)) | {len(sig) - 1}):
        bad = bytearray(sig); bad[i] ^= 0x01
        assert not t.verify(b"m", bytes(bad)), f"flip at byte {i} accepted"
