"""Request signer backed by a persisted Ed25519 key."""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


class Signer:
    def __init__(self, store, key_id="request-signing"):
        raw = store.get(key_id)
        if raw is None:
            raw = Ed25519PrivateKey.generate().private_bytes_raw()
            store.put(key_id, raw)
        self._sk = Ed25519PrivateKey.from_private_bytes(raw)
        self._pk = self._sk.public_key()

    def public_key(self) -> bytes:
        return self._pk.public_bytes_raw()

    def sign(self, payload: bytes) -> bytes:
        return self._sk.sign(payload)

    def verify(self, payload: bytes, signature: bytes) -> bool:
        try:
            self._pk.verify(signature, payload)
            return True
        except Exception:
            return False
