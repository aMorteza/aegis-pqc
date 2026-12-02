"""Release-signing keys on disk. The Ed25519 key is an unencrypted PKCS#8 PEM file, created on first use (mode 0600).
Migrated by Aegis-PQC: the ML-DSA-65 (FIPS 204) keypair is persisted next to it in `<path>.ml-dsa-65`
(public key || secret key, mode 0600) and is created on first use as well."""
import os

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pqcrypto.sign import ml_dsa_65

ML_DSA_65_PK_LEN = 1952


def _write_private(path: str, data: bytes) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def load_or_create(path: str) -> Ed25519PrivateKey:
    if os.path.exists(path):
        with open(path, "rb") as f:
            return serialization.load_pem_private_key(f.read(), password=None)
    key = Ed25519PrivateKey.generate()
    _write_private(path, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return key


def load_or_create_ml_dsa(path: str) -> tuple[bytes, bytes]:
    """(public, secret) ML-DSA-65 keypair persisted alongside the Ed25519 key at `path`."""
    ml_path = path + ".ml-dsa-65"
    if os.path.exists(ml_path):
        with open(ml_path, "rb") as f:
            raw = f.read()
        return raw[:ML_DSA_65_PK_LEN], raw[ML_DSA_65_PK_LEN:]
    pk, sk = ml_dsa_65.keygen()
    _write_private(ml_path, bytes(pk) + bytes(sk))
    return bytes(pk), bytes(sk)
