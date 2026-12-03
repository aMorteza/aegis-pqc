"""Key material for journal signing.

Keys are created once per tenant and stored in the vault; this module only
knows how to mint and load them.
"""
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric import dsa as _dsa

TENANT_KEY_BITS = 3072
LEGACY_CURVE = ec.SECP256R1


def new_rsa_key(bits: int = TENANT_KEY_BITS):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)


def new_ec_key():
    return ec.generate_private_key(LEGACY_CURVE())


def new_p384_key():
    return ec.generate_private_key(ec.SECP384R1())


def new_edwards_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def edwards_public_from_raw(raw: bytes) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_public_bytes(raw)


def new_archive_dsa_key():
    # The 2014 archive verifier still only speaks DSA.
    return _dsa.generate_private_key(key_size=2048)


def load_public(pem: bytes):
    return serialization.load_pem_public_key(pem)


def rsa_public_from_numbers(n: int, e: int):
    return rsa.RSAPublicNumbers(e, n).public_key()
