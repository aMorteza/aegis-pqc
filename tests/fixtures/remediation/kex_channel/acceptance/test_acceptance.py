"""Hidden acceptance tests (run by `aegis qualify`, never shown to the model). Public API only, plus one
check that the ML-KEM-768 shared secret really feeds the session key."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from pqcrypto.kem import ml_kem_768
from channel.session import Endpoint

ML_KEM_768_EK, ML_KEM_768_CT = 1184, 1088


def _accept(server, t):
    try:
        return server.accept(t)
    except Exception:
        return None


def test_agreement_preserved():
    server = Endpoint()
    t, k = Endpoint.initiate(server.public_bundle())
    assert len(k) == 32 and server.accept(t) == k
    assert _accept(Endpoint(), t) != k


def test_bundle_and_transcript_carry_ml_kem_768():
    server = Endpoint()
    assert len(server.public_bundle()) >= 32 + ML_KEM_768_EK
    t, _ = Endpoint.initiate(server.public_bundle())
    assert len(t) >= 32 + ML_KEM_768_CT


def test_classical_only_inputs_rejected():
    server = Endpoint()
    classical = X25519PrivateKey.generate().public_key().public_bytes_raw()
    with pytest.raises(Exception):
        server.accept(classical)
    with pytest.raises(Exception):
        Endpoint.initiate(server.public_bundle()[:32])


def test_every_transcript_byte_matters():
    server = Endpoint()
    t, k = Endpoint.initiate(server.public_bundle())
    for i in sorted(set(range(0, len(t), 47)) | {len(t) - 1}):
        bad = bytearray(t); bad[i] ^= 0x01
        assert _accept(server, bytes(bad)) != k, f"flip at byte {i} kept the same key"


def test_ml_kem_secret_feeds_the_session_key(monkeypatch):
    server = Endpoint()
    t, k = Endpoint.initiate(server.public_bundle())
    real, calls = ml_kem_768.decaps, []

    def skewed(sk, ct):
        calls.append(1)
        ss = bytearray(real(sk, ct)); ss[0] ^= 0x01
        return bytes(ss)

    monkeypatch.setattr(ml_kem_768, "decaps", skewed)
    k2 = _accept(server, t)
    if not calls:
        pytest.skip("decapsulation not reached through the ml_kem_768 module attribute")
    assert k2 != k, "the session key does not depend on the ML-KEM-768 shared secret"
