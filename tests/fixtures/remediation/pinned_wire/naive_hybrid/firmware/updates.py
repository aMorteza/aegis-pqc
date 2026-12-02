"""Firmware update packaging (naive hybrid migration: what a model gets if it follows the task and ignores the
boot-ROM constraint). Layout: image || Ed25519 signature (64) || ML-DSA-65 signature."""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pqcrypto.sign import ml_dsa_65

SIG_LEN = 64
ML_SIG_LEN = 3309


class UpdateSigner:
    def __init__(self, private_key: Ed25519PrivateKey):
        self._sk = private_key
        self._ml_pk, self._ml_sk = ml_dsa_65.keygen()

    def fused_public_key(self) -> bytes:
        return self._sk.public_key().public_bytes_raw()

    def package(self, image: bytes) -> bytes:
        return image + self._sk.sign(image) + bytes(ml_dsa_65.sign(self._ml_sk, image))

    def preflight(self, update: bytes) -> bool:
        image = update[:-(SIG_LEN + ML_SIG_LEN)]
        sig = update[len(image):]
        try:
            self._sk.public_key().verify(sig[:SIG_LEN], image)
            ml_dsa_65.verify(self._ml_pk, image, sig[SIG_LEN:])
            return True
        except Exception:
            return False
