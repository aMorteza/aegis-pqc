"""Append-side signing: the writer signs every entry with hybrid Ed25519 + ML-DSA-65 keys."""
import base64

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pqcrypto.sign import ml_dsa_65

from .codec import canonical
from .hybrid import SIG_HDR


class EntrySigner:
    def __init__(self):
        self._sk = Ed25519PrivateKey.generate()
        self._ml_pk, self._ml_sk = ml_dsa_65.keygen()

    def public_key(self) -> bytes:
        """Opaque public key handed to readers (EntryVerifier): Ed25519 || ML-DSA-65."""
        return self._sk.public_key().public_bytes_raw() + bytes(self._ml_pk)

    def sign_entry(self, entry: dict) -> dict:
        msg = canonical(entry)
        sig = SIG_HDR + self._sk.sign(msg) + bytes(ml_dsa_65.sign(self._ml_sk, msg))
        return dict(entry, sig=base64.b64encode(sig).decode())
