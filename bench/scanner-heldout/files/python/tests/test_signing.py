from unittest import mock

import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

from ledgerd.crypto import signing, sign_journal, verify_journal


@pytest.fixture(scope="module")
def small_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def test_roundtrip(small_key):
    sig = sign_journal(small_key, b"journal")
    assert verify_journal(small_key.public_key(), b"journal", sig)


def test_tamper_rejected(small_key):
    sig2 = sign_journal(small_key, b"journal")
    assert not verify_journal(small_key.public_key(), b"journa1", sig2)


def test_bootstrap_uses_vault_key():
    fake_rsa_key = mock.MagicMock(name="FakeRSAPrivateKey")
    with mock.patch.object(signing.keys, "new_rsa_key", return_value=fake_rsa_key) as m:
        assert signing.bootstrap_signer() is fake_rsa_key
    m.assert_called_once()


def test_receipt_signature_is_der():
    with mock.patch("ledgerd.crypto.signing.ec.ECDSA") as fake_ecdsa:
        fake_ecdsa.return_value = mock.sentinel.alg
        with mock.patch.object(signing.keys, "new_ec_key") as k:
            signing.sign_receipt(b"r")
    k.return_value.sign.assert_called_once_with(b"r", mock.sentinel.alg)
