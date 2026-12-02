"""Signs release artifacts with the persisted hybrid Ed25519 + ML-DSA-65 release keys (migrated by Aegis-PQC).
Signature: SIG_HDR || Ed25519 signature (64) || ML-DSA-65 signature; valid only if BOTH verify."""
from cryptography.hazmat.primitives import serialization
from pqcrypto.sign import ml_dsa_65

from .keys import load_or_create, load_or_create_ml_dsa

SIG_HDR = b"REL-HYB1"


class ReleaseSigner:
    def __init__(self, key_path: str):
        self._sk = load_or_create(key_path)
        self._pk = self._sk.public_key()
        self._ml_pk, self._ml_sk = load_or_create_ml_dsa(key_path)

    def public_key_pem(self) -> bytes:
        return self._pk.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

    def ml_dsa_public_key(self) -> bytes:
        return self._ml_pk

    def sign_artifact(self, data: bytes) -> bytes:
        return SIG_HDR + self._sk.sign(data) + bytes(ml_dsa_65.sign(self._ml_sk, data))

    def verify_artifact(self, data: bytes, signature: bytes) -> bool:
        if not signature.startswith(SIG_HDR):
            return False
        body = signature[len(SIG_HDR):]
        try:
            self._pk.verify(body[:64], data)
            ml_dsa_65.verify(self._ml_pk, data, body[64:])
            return True
        except Exception:
            return False
