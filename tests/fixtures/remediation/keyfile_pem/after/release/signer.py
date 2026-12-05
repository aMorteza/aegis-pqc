"""Signs release artifacts with the persisted Ed25519 release key, migrated by Aegis-PQC to a staged hybrid
Ed25519 + ML-DSA-65 rollout: AEGIS_PQC_SIGNATURE_MODE (read at every call) decides the signature kind. The
ML-DSA key is persisted beside the PEM key and created only on first need (hybrid signing or export)."""
from cryptography.hazmat.primitives import serialization
from pqcrypto.sign import ml_dsa_65

from . import aegis_pqc_rollout as rollout
from .keys import load_ml_dsa, load_or_create, load_or_create_ml_dsa


class ReleaseSigner:
    def __init__(self, key_path: str):
        self._path = key_path
        self._sk = load_or_create(key_path)
        self._pk = self._sk.public_key()
        self._ml = None  # (public, secret): loaded or created on first need

    def _ml_keypair(self) -> tuple[bytes, bytes]:
        if self._ml is None:
            self._ml = load_or_create_ml_dsa(self._path)
        return self._ml

    def public_key_pem(self) -> bytes:
        return self._pk.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

    def pqc_public_key_bytes(self) -> bytes:
        return self._ml_keypair()[0]

    def sign_artifact(self, data: bytes) -> bytes:
        return rollout.sign(rollout.mode(), data, lambda p: self._sk.sign(p),
                            lambda p: bytes(ml_dsa_65.sign(self._ml_keypair()[1], p)))

    def verify_artifact(self, data: bytes, signature: bytes) -> bool:
        mode = rollout.mode()
        pqc_pk = None
        if mode != "classical":
            if self._ml is None:
                self._ml = load_ml_dsa(self._path)  # read only: verifying never creates a key
            pqc_pk = self._ml[0] if self._ml is not None else rollout.peer_pqc_key(self._pk.public_bytes_raw())

        def verify_classical(s, p):
            try:
                self._pk.verify(s, p)
                return True
            except Exception:
                return False

        def verify_pqc(s, p):
            ml_dsa_65.verify(pqc_pk, p, s)
            return True

        # No key: the helper rejects hybrid in accept-both and raises RolloutConfigError in the hybrid modes.
        return rollout.verify(mode, data, signature, verify_classical, verify_pqc if pqc_pk else None)
