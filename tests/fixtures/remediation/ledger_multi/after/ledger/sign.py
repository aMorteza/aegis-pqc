"""Append-side signing: the writer signs every entry with its Ed25519 key, migrated by Aegis-PQC to a staged
hybrid Ed25519 + ML-DSA-65 (FIPS 204) rollout. AEGIS_PQC_SIGNATURE_MODE (read at every call) decides whether "sig"
carries Ed25519 or the hybrid encoding. Readers get this writer's ML-DSA public key from pqc_public_key_bytes()
(distributed via AEGIS_PQC_PEER_KEYS or EntryVerifier's pqc_public_key argument)."""
import base64

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pqcrypto.sign import ml_dsa_65

from . import aegis_pqc_rollout as rollout
from .codec import canonical


class EntrySigner:
    def __init__(self):
        self._sk = Ed25519PrivateKey.generate()
        self._ml = None  # (public, secret) ML-DSA-65 key: created on first need

    def _ml_keypair(self):
        if self._ml is None:
            pk, sk = ml_dsa_65.keygen()
            self._ml = (bytes(pk), bytes(sk))
        return self._ml

    def public_key(self) -> bytes:
        """Opaque public key handed to readers (EntryVerifier): the raw Ed25519 key, unchanged."""
        return self._sk.public_key().public_bytes_raw()

    def pqc_public_key_bytes(self) -> bytes:
        """This writer's ML-DSA-65 public key, for readers' AEGIS_PQC_PEER_KEYS file (creates the key if absent)."""
        return self._ml_keypair()[0]

    def sign_entry(self, entry: dict) -> dict:
        sig = rollout.sign(rollout.mode(), canonical(entry), lambda p: self._sk.sign(p),
                           lambda p: bytes(ml_dsa_65.sign(self._ml_keypair()[1], p)))
        return dict(entry, sig=base64.b64encode(sig).decode())
