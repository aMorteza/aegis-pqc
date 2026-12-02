"""Token service: MIGRATED to hybrid Ed25519 + ML-DSA-65. Public API unchanged."""
from hybrid_signer import HybridSigner


class TokenService:
    def __init__(self, private_key=None, ml_keypair=None):
        ml_pk, ml_sk = ml_keypair if ml_keypair is not None else (None, None)
        self._signer = HybridSigner(ed_key=private_key, ml_pk=ml_pk, ml_sk=ml_sk)
    def public_key_bytes(self): return self._signer.public_material()["ed25519"]
    def sign(self, payload: bytes) -> bytes: return self._signer.sign(payload)
    def verify(self, payload: bytes, signature: bytes) -> bool: return self._signer.verify(payload, signature)
