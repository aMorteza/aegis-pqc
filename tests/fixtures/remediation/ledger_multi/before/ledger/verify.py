"""Read-side verification of ledger entries."""
import base64
import binascii

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .codec import canonical


class EntryVerifier:
    def __init__(self, public_key: bytes):
        self._pk = Ed25519PublicKey.from_public_bytes(public_key)

    def verify_entry(self, entry: dict) -> bool:
        try:
            sig = base64.b64decode(entry["sig"], validate=True)
        except (KeyError, binascii.Error):
            return False
        try:
            self._pk.verify(sig, canonical(entry))
            return True
        except InvalidSignature:
            return False

    def verify_chain(self, entries: list) -> bool:
        return all(self.verify_entry(e) for e in entries)
