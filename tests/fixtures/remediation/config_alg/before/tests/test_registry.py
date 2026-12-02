import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
from signing.registry import make_signer


def test_default_from_settings_roundtrip():
    s = make_signer()
    assert s.verify(b"m", s.sign(b"m")) and not s.verify(b"n", s.sign(b"m"))


def test_hmac_option():
    s = make_signer("hmac-sha256", key=b"k" * 32)
    assert s.verify(b"m", s.sign(b"m")) and not make_signer("hmac-sha256", key=b"j" * 32).verify(b"m", s.sign(b"m"))


def test_unknown_algorithm():
    with pytest.raises(ValueError):
        make_signer("rot13")
