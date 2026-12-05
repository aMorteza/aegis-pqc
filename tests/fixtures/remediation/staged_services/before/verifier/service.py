"""Verifier service: checks messages from the signer service against the signer's raw Ed25519 public key."""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


class VerifierService:
    def __init__(self, public_key: bytes):
        self._pk = Ed25519PublicKey.from_public_bytes(public_key)

    def verify(self, message: bytes, signature: bytes) -> bool:
        try:
            self._pk.verify(signature, message)
            return True
        except Exception:
            return False
