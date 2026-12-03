"""Release-token signer. The private key is a non-exportable HSM object (see hsm.py, policy KM-3)."""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

KEY_LABEL = "release-signing-2024"


class ReleaseSigner:
    def __init__(self, hsm, label: str = KEY_LABEL):
        self._hsm, self._label = hsm, label
        self._pk = Ed25519PublicKey.from_public_bytes(hsm.public_key(label))

    def public_key_bytes(self) -> bytes:
        return self._hsm.public_key(self._label)

    def sign(self, payload: bytes) -> bytes:
        return self._hsm.sign(self._label, "CKM_EDDSA", payload)

    def verify(self, payload: bytes, signature: bytes) -> bool:
        try:
            self._pk.verify(signature, payload)
            return True
        except Exception:
            return False
