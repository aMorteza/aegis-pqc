import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from signing import settings
from signing.registry import HYBRID_HDR, make_signer


def test_equivalence_default_and_legacy_name_are_hybrid():
    assert settings.ALGORITHM == "ed25519-ml-dsa-65"
    for name in (None, "ed25519", "ed25519-ml-dsa-65"):
        s = make_signer(name)
        sig = s.sign(b"m")
        assert sig.startswith(HYBRID_HDR) and s.verify(b"m", sig)


def test_tamper_in_either_half_rejected():
    s = make_signer("ed25519")
    sig = s.sign(b"m")
    for i in (len(HYBRID_HDR) + 9, len(sig) - 1):
        t = bytearray(sig); t[i] ^= 1
        assert not s.verify(b"m", bytes(t))


def test_classical_only_and_wrong_header_rejected():
    s = make_signer("ed25519")
    sig = s.sign(b"m")
    assert not s.verify(b"m", s._sk.sign(b"m"))
    assert not s.verify(b"m", b"W" * len(HYBRID_HDR) + sig[len(HYBRID_HDR):])
