import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pqcrypto.sign import ml_dsa_65
from hybrid_signer import HybridSigner, _HDR
from token_service import TokenService


def test_equivalence_and_tamper():
    t = TokenService()
    sig = t.sign(b"m")
    assert sig.startswith(_HDR) and t.verify(b"m", sig)
    for i in (len(_HDR) + 3, len(sig) - 1):
        bad = bytearray(sig); bad[i] ^= 1
        assert not t.verify(b"m", bytes(bad))


def test_classical_only_and_wrong_header_rejected():
    k = Ed25519PrivateKey.generate(); kp = ml_dsa_65.keygen()
    t = TokenService(private_key=k, ml_keypair=kp)
    assert not t.verify(b"m", k.sign(b"m"))
    assert not t.verify(b"m", b"X" * len(_HDR) + t.sign(b"m")[len(_HDR):])


def test_keys_must_be_complete():
    pk, sk = ml_dsa_65.keygen()
    with pytest.raises(ValueError):
        HybridSigner(ml_pk=pk)
    with pytest.raises(ValueError):
        HybridSigner(ed_key=Ed25519PrivateKey.generate())
