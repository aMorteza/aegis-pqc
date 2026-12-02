"""Signs release artifacts with the persisted Ed25519 release key."""
from cryptography.hazmat.primitives import serialization

from .keys import load_or_create


class ReleaseSigner:
    def __init__(self, key_path: str):
        self._sk = load_or_create(key_path)
        self._pk = self._sk.public_key()

    def public_key_pem(self) -> bytes:
        return self._pk.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

    def sign_artifact(self, data: bytes) -> bytes:
        return self._sk.sign(data)

    def verify_artifact(self, data: bytes, signature: bytes) -> bool:
        try:
            self._pk.verify(signature, data)
            return True
        except Exception:
            return False
