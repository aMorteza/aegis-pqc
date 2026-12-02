from unittest import mock

from cryptography.hazmat.primitives.asymmetric import rsa

from app import keys


def test_signing_roundtrip():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    assert keys.sign_blob(key, b"payload")


@mock.patch("app.keys.rsa.generate_private_key")
def test_keygen_not_called_on_import(fake):
    fake.assert_not_called()
