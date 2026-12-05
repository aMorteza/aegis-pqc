"""Verifier service: checks messages from the signer service against the signer's raw Ed25519 public key.

Migrated by Aegis-PQC to a staged hybrid Ed25519 + ML-DSA-65 (FIPS 204) rollout: AEGIS_PQC_SIGNATURE_MODE (read at
every call) decides which signature kinds verify. The signer's ML-DSA-65 public key comes from the optional
pqc_public_key argument, else from the AEGIS_PQC_PEER_KEYS file, keyed on the Ed25519 key this service holds."""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pqcrypto.sign import ml_dsa_65

from . import aegis_pqc_rollout as rollout


class VerifierService:
    def __init__(self, public_key: bytes, pqc_public_key: bytes | None = None):
        self._raw = bytes(public_key)
        self._pk = Ed25519PublicKey.from_public_bytes(public_key)
        self._pqc_pk = bytes(pqc_public_key) if pqc_public_key is not None else None

    def verify(self, message: bytes, signature: bytes) -> bool:
        mode = rollout.mode()
        pqc_pk = None
        if mode != "classical":
            pqc_pk = self._pqc_pk if self._pqc_pk is not None else rollout.peer_pqc_key(self._raw)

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
        return rollout.verify(mode, message, signature, verify_classical, verify_pqc if pqc_pk else None)
