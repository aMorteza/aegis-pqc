import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pqcrypto.sign import ml_dsa_65
from verifier.aegis_pqc_rollout import PREFIX, RolloutConfigError
from verifier.aegis_pqc_rollout import sign as rollout_sign
from verifier.service import VerifierService

MODES = ("classical", "accept-both", "sign-hybrid", "hybrid-only")


def _mode(mp, mode):
    mp.setenv("AEGIS_PQC_SIGNATURE_MODE", mode)


def _signer():
    """A signer's keys: (Ed25519 private key, raw Ed25519 public key, ML-DSA public, ML-DSA secret)."""
    sk = Ed25519PrivateKey.generate()
    pk, msk = ml_dsa_65.keygen()
    return sk, sk.public_key().public_bytes_raw(), bytes(pk), bytes(msk)


def _classical(k, msg=b"m"):
    return k[0].sign(msg)


def _hybrid(k, msg=b"m"):
    return rollout_sign("sign-hybrid", msg, k[0].sign, lambda p: bytes(ml_dsa_65.sign(k[3], p)))


def _verifier(k):
    return VerifierService(k[1], pqc_public_key=k[2])


def test_classical_round_trip_in_every_mode_but_hybrid_only(monkeypatch):
    k = _signer()
    v = _verifier(k)
    for mode in MODES:
        _mode(monkeypatch, mode)
        assert v.verify(b"m", _classical(k)) is (mode != "hybrid-only")
        assert v.verify(b"x", _classical(k)) is False


def test_hybrid_accepted_in_every_mode_but_classical(monkeypatch):
    k = _signer()
    v = _verifier(k)
    for mode in MODES:
        _mode(monkeypatch, mode)
        assert v.verify(b"m", _hybrid(k)) is (mode != "classical")
        assert v.verify(b"x", _hybrid(k)) is False


@pytest.mark.parametrize("mode", ("accept-both", "sign-hybrid", "hybrid-only"))
def test_tamper_in_either_half_or_prefix_rejected(monkeypatch, mode):
    k = _signer()
    v = _verifier(k)
    _mode(monkeypatch, mode)
    h = _hybrid(k)
    for i in (0, len(PREFIX) + 5, len(h) - 1):
        t = bytearray(h); t[i] ^= 1
        assert v.verify(b"m", bytes(t)) is False
    assert v.verify(b"m", h) is True


def test_classical_tamper_rejected(monkeypatch):
    k = _signer()
    v = _verifier(k)
    t = bytearray(_classical(k)); t[-1] ^= 1
    for mode in ("classical", "accept-both", "sign-hybrid"):
        _mode(monkeypatch, mode)
        assert v.verify(b"m", bytes(t)) is False


def test_foreign_signer_rejected(monkeypatch):
    k, other = _signer(), _signer()
    _mode(monkeypatch, "accept-both")
    assert _verifier(k).verify(b"m", _classical(other)) is False
    assert _verifier(k).verify(b"m", _hybrid(other)) is False
    assert VerifierService(k[1], pqc_public_key=other[2]).verify(b"m", _hybrid(k)) is False


def test_peer_file_supplies_the_signer_key(monkeypatch, tmp_path):
    k, other = _signer(), _signer()
    f = tmp_path / "peers.json"
    f.write_text(json.dumps({k[1].hex(): k[2].hex(), other[1].hex(): other[2].hex()}))
    monkeypatch.setenv("AEGIS_PQC_PEER_KEYS", str(f))
    v = VerifierService(k[1])
    for mode in ("accept-both", "sign-hybrid", "hybrid-only"):
        _mode(monkeypatch, mode)
        assert v.verify(b"m", _hybrid(k)) is True and v.verify(b"m", _hybrid(other)) is False
    assert VerifierService(k[1], pqc_public_key=other[2]).verify(b"m", _hybrid(k)) is False  # explicit key wins


def test_missing_signer_key(monkeypatch):
    k = _signer()
    v = VerifierService(k[1])
    _mode(monkeypatch, "accept-both")
    assert v.verify(b"m", _hybrid(k)) is False and v.verify(b"m", _classical(k)) is True
    for mode in ("sign-hybrid", "hybrid-only"):
        _mode(monkeypatch, mode)
        with pytest.raises(RolloutConfigError):
            v.verify(b"m", _classical(k))


def test_invalid_mode_fails_closed(monkeypatch):
    k = _signer()
    _mode(monkeypatch, "bogus")
    with pytest.raises(ValueError):
        _verifier(k).verify(b"m", _classical(k))
