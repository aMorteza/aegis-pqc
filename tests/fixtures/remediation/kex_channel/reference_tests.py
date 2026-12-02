import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pqcrypto.kem import ml_kem_768
from channel.session import INFO, TRANSCRIPT_HDR, Endpoint


def test_equivalence_hybrid_agreement():
    server = Endpoint()
    t, k = Endpoint.initiate(server.public_bundle())
    assert t.startswith(TRANSCRIPT_HDR) and len(t) == len(TRANSCRIPT_HDR) + 32 + 1088
    assert server.accept(t) == k


def test_key_binds_both_secrets_known_answer():
    server = Endpoint()
    t, k = Endpoint.initiate(server.public_bundle())
    body = t[len(TRANSCRIPT_HDR):]
    x = server._sk.exchange(X25519PublicKey.from_public_bytes(body[:32]))
    ml = bytes(ml_kem_768.decaps(server._ml_sk, body[32:]))
    x_pk = server.public_bundle()[:32]
    expected = HKDF(hashes.SHA256(), 32, salt=None, info=INFO + t + x_pk).derive(ml + x)
    assert k == expected


def test_tamper_changes_or_rejects():
    server = Endpoint()
    t, k = Endpoint.initiate(server.public_bundle())
    for i in (len(TRANSCRIPT_HDR) + 40, len(t) - 1):
        bad = bytearray(t); bad[i] ^= 1
        assert server.accept(bytes(bad)) != k


def test_classical_only_and_wrong_header_rejected():
    server = Endpoint()
    t, _ = Endpoint.initiate(server.public_bundle())
    with pytest.raises(ValueError):
        server.accept(X25519PrivateKey.generate().public_key().public_bytes_raw())
    with pytest.raises(ValueError):
        server.accept(b"Q" * len(TRANSCRIPT_HDR) + t[len(TRANSCRIPT_HDR):])
