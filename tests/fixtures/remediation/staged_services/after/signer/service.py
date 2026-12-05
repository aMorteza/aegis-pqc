"""Signer service: issues messages signed with its Ed25519 key. Deployed separately from the verifier service,
which receives this service's raw public key out of band.

Migrated by Aegis-PQC to a staged hybrid Ed25519 + ML-DSA-65 (FIPS 204) rollout: AEGIS_PQC_SIGNATURE_MODE (read at
every call) decides whether sign() returns Ed25519 or the hybrid encoding. Operators export pqc_public_key_bytes()
to every verifier (AEGIS_PQC_PEER_KEYS) before moving signers to sign-hybrid."""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pqcrypto.sign import ml_dsa_65

from . import aegis_pqc_rollout as rollout


class SignerService:
    def __init__(self, private_key: Ed25519PrivateKey | None = None, ml_keypair: tuple[bytes, bytes] | None = None):
        self._sk = private_key or Ed25519PrivateKey.generate()
        self._ml = (bytes(ml_keypair[0]), bytes(ml_keypair[1])) if ml_keypair is not None else None
        # A persisted Ed25519 identity needs its persisted ML-DSA half: never mint a fresh one for it.
        self._fresh = private_key is None

    def _ml_keypair(self) -> tuple[bytes, bytes]:
        if self._ml is None:
            if not self._fresh:
                raise ValueError("existing Ed25519 key given without its ML-DSA-65 keypair; pass ml_keypair")
            pk, sk = ml_dsa_65.keygen()
            self._ml = (bytes(pk), bytes(sk))
        return self._ml

    def export_ml_keypair(self) -> tuple[bytes, bytes]:
        """(public, secret) ML-DSA-65 key bytes; creates the key if absent. Store the secret like the Ed25519 key."""
        return self._ml_keypair()

    def public_key(self) -> bytes:
        return self._sk.public_key().public_bytes_raw()

    def pqc_public_key_bytes(self) -> bytes:
        return self._ml_keypair()[0]

    def sign(self, message: bytes) -> bytes:
        return rollout.sign(rollout.mode(), message, lambda p: self._sk.sign(p),
                            lambda p: bytes(ml_dsa_65.sign(self._ml_keypair()[1], p)))
