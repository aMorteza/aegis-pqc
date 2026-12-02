"""Key management for the settlement service.

Historically this module used RSA everywhere; see ADR-0042 for the move to
hybrid ML-DSA. This docstring mentions ECDSA and Ed25519 for context only.
"""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric import ed25519 as edkeys
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.asymmetric import dsa, dh


def new_signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def sign_blob(private_key, blob: bytes) -> bytes:
    if private_key.key_size < 2048:
        raise ValueError("RSA keys below 2048 bits are rejected")
    return private_key.sign(
        blob,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256(),
    )


def new_ecdsa_key():
    return ec.generate_private_key(ec.SECP256R1())


def ecdsa_sign(key, data: bytes) -> bytes:
    return key.sign(data, ec.ECDSA(hashes.SHA256()))


def new_device_identity():
    return edkeys.Ed25519PrivateKey.generate()


def agree(peer_public):
    ours = X25519PrivateKey.generate()
    return ours.exchange(peer_public)


def legacy_dsa_key():
    return dsa.generate_private_key(key_size=2048)


def legacy_dh_params():
    return dh.generate_parameters(generator=2, key_size=2048)
