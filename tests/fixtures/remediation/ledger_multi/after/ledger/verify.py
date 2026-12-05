"""Read-side verification of ledger entries, migrated by Aegis-PQC to a staged hybrid Ed25519 + ML-DSA-65 rollout:
AEGIS_PQC_SIGNATURE_MODE (read at every call) decides which signature kinds verify. The writer's ML-DSA-65 public
key comes from the optional pqc_public_key argument, else from the AEGIS_PQC_PEER_KEYS file (keyed on the Ed25519
public key this reader already holds)."""
import base64
import binascii

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pqcrypto.sign import ml_dsa_65

from . import aegis_pqc_rollout as rollout
from .codec import canonical


class EntryVerifier:
    def __init__(self, public_key: bytes, pqc_public_key: bytes | None = None):
        self._raw = bytes(public_key)
        self._pk = Ed25519PublicKey.from_public_bytes(public_key)
        self._pqc_pk = bytes(pqc_public_key) if pqc_public_key is not None else None

    def verify_entry(self, entry: dict) -> bool:
        mode = rollout.mode()
        try:
            sig = base64.b64decode(entry["sig"], validate=True)
        except (KeyError, binascii.Error):
            return False
        pqc_pk = None
        if mode != "classical":
            pqc_pk = self._pqc_pk if self._pqc_pk is not None else rollout.peer_pqc_key(self._raw)

        def verify_classical(s, p):
            try:
                self._pk.verify(s, p)
                return True
            except InvalidSignature:
                return False

        def verify_pqc(s, p):
            ml_dsa_65.verify(pqc_pk, p, s)
            return True

        # No key: the helper rejects hybrid in accept-both and raises RolloutConfigError in the hybrid modes.
        return rollout.verify(mode, canonical(entry), sig, verify_classical, verify_pqc if pqc_pk else None)

    def verify_chain(self, entries: list) -> bool:
        return all(self.verify_entry(e) for e in entries)
