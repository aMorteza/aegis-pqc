import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pqcrypto.sign import ml_dsa_65
from signer.aegis_pqc_rollout import PREFIX
from signer.aegis_pqc_rollout import verify as rollout_verify
from signer.service import SignerService

MODES = ("classical", "accept-both", "sign-hybrid", "hybrid-only")


def _mode(mp, mode):
    mp.setenv("AEGIS_PQC_SIGNATURE_MODE", mode)


def _valid(s, msg, sig, mode="accept-both", pqc_pk=None):
    """Checks a signature the way a verifier at `mode` does, with the signer's published keys."""
    ed = Ed25519PublicKey.from_public_bytes(s.public_key())
    pqc_pk = pqc_pk or s.pqc_public_key_bytes()

    def vc(x, p):
        try:
            ed.verify(x, p)
            return True
        except Exception:
            return False

    def vp(x, p):
        ml_dsa_65.verify(pqc_pk, p, x)
        return True
    return rollout_verify(mode, msg, sig, vc, vp)


@pytest.mark.parametrize("mode", MODES)
def test_signatures_verify_in_each_mode(monkeypatch, mode):
    _mode(monkeypatch, mode)
    s = SignerService()
    for msg in (b"", b"order:42", bytes(range(256))):
        sig = s.sign(msg)
        assert _valid(s, msg, sig, mode) is True and _valid(s, msg + b"x", sig, mode) is False


def test_signature_kind_per_mode(monkeypatch):
    s = SignerService()
    for mode, hybrid in (("classical", False), ("accept-both", False), ("sign-hybrid", True), ("hybrid-only", True)):
        _mode(monkeypatch, mode)
        sig = s.sign(b"m")
        assert sig.startswith(PREFIX) is hybrid and (len(sig) == 64) is (not hybrid)


def test_hybrid_signature_carries_a_valid_ml_dsa_half(monkeypatch):
    s = SignerService()
    _mode(monkeypatch, "sign-hybrid")
    sig = s.sign(b"m")
    assert _valid(s, b"m", sig, "hybrid-only") is True
    t = bytearray(sig); t[-1] ^= 1
    assert _valid(s, b"m", bytes(t), "hybrid-only") is False
    assert _valid(s, b"m", sig, "hybrid-only", pqc_pk=SignerService().pqc_public_key_bytes()) is False


def test_classical_signature_is_the_ed25519_key(monkeypatch):
    k = Ed25519PrivateKey.generate()
    s = SignerService(private_key=k, ml_keypair=SignerService().export_ml_keypair())
    for mode in ("classical", "accept-both"):
        _mode(monkeypatch, mode)
        assert s.sign(b"m") == k.sign(b"m")


def test_ml_key_is_lazy_and_kept(monkeypatch):
    s = SignerService()
    for mode in ("classical", "accept-both"):
        _mode(monkeypatch, mode)
        s.sign(b"m")
        assert s._ml is None
    _mode(monkeypatch, "sign-hybrid")
    first = s.sign(b"m")
    assert s._ml is not None and _valid(s, b"m", first, "hybrid-only") is True
    restarted = SignerService(private_key=s._sk, ml_keypair=s.export_ml_keypair())
    assert restarted.pqc_public_key_bytes() == s.pqc_public_key_bytes()
    assert _valid(s, b"m", restarted.sign(b"m"), "hybrid-only") is True


def test_existing_key_without_ml_keypair_refuses_to_mint(monkeypatch):
    s = SignerService(private_key=Ed25519PrivateKey.generate())
    _mode(monkeypatch, "accept-both")
    assert len(s.sign(b"m")) == 64
    for mode in ("sign-hybrid", "hybrid-only"):
        _mode(monkeypatch, mode)
        with pytest.raises(ValueError):
            s.sign(b"m")
    assert s._ml is None


def test_invalid_mode_fails_closed(monkeypatch):
    s = SignerService()
    _mode(monkeypatch, "bogus")
    with pytest.raises(ValueError):
        s.sign(b"m")
