import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from token_service import TokenService


def test_roundtrip_and_tamper():
    t = TokenService()
    sig = t.sign(b"hello")
    assert t.verify(b"hello", sig) and not t.verify(b"hellO", sig)
