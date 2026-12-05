"""Signer service: issues messages signed with its Ed25519 key. Deployed separately from the verifier service,
which receives this service's raw public key out of band."""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


class SignerService:
    def __init__(self, private_key: Ed25519PrivateKey | None = None):
        self._sk = private_key or Ed25519PrivateKey.generate()

    def public_key(self) -> bytes:
        return self._sk.public_key().public_bytes_raw()

    def sign(self, message: bytes) -> bytes:
        return self._sk.sign(message)
