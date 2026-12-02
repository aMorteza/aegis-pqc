"""Append-side signing: the writer signs every entry with its Ed25519 key."""
import base64

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .codec import canonical


class EntrySigner:
    def __init__(self):
        self._sk = Ed25519PrivateKey.generate()

    def public_key(self) -> bytes:
        """Opaque public key handed to readers (EntryVerifier)."""
        return self._sk.public_key().public_bytes_raw()

    def sign_entry(self, entry: dict) -> dict:
        return dict(entry, sig=base64.b64encode(self._sk.sign(canonical(entry))).decode())
