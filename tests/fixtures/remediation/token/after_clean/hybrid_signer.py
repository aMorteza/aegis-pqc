"""Hybrid Ed25519 + ML-DSA-65 (FIPS 204) signer. A token is valid only if BOTH signatures verify.
Signature: _HDR || Ed25519 signature (64) || ML-DSA-65 signature."""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pqcrypto.sign import ml_dsa_65

_HDR = b"AEGIS-HYBRID-2"


class HybridSigner:
    def __init__(self, ed_key=None, ml_pk=None, ml_sk=None):
        if (ml_pk is None) != (ml_sk is None):
            raise ValueError("pass both ml_pk and ml_sk, or neither")
        if ed_key is not None and ml_pk is None:
            # A persisted Ed25519 identity needs its persisted ML-DSA half too.
            raise ValueError("existing Ed25519 key given without its ML-DSA-65 keypair")
        self._ed = ed_key or Ed25519PrivateKey.generate()
        self._ed_pk = self._ed.public_key()
        if ml_pk is None:
            ml_pk, ml_sk = ml_dsa_65.keygen()
        self._ml_pk, self._ml_sk = bytes(ml_pk), bytes(ml_sk)

    def public_material(self):
        return {"ed25519": self._ed_pk.public_bytes_raw(), "ml_dsa_65": self._ml_pk}

    def export_ml_keypair(self):
        return self._ml_pk, self._ml_sk

    def sign(self, payload: bytes) -> bytes:
        return _HDR + self._ed.sign(payload) + bytes(ml_dsa_65.sign(self._ml_sk, payload))

    def verify(self, payload: bytes, signature: bytes) -> bool:
        if not signature.startswith(_HDR):
            return False
        body = signature[len(_HDR):]
        try:
            self._ed_pk.verify(body[:64], payload)
            ml_dsa_65.verify(self._ml_pk, payload, body[64:])
            return True
        except Exception:
            return False
