"""Read-side verification of ledger entries: both the Ed25519 and the ML-DSA-65 signature must verify."""
import base64
import binascii

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pqcrypto.sign import ml_dsa_65

from .codec import canonical
from .hybrid import ED_PK_LEN, ED_SIG_LEN, SIG_HDR


class EntryVerifier:
    def __init__(self, public_key: bytes):
        self._pk = Ed25519PublicKey.from_public_bytes(public_key[:ED_PK_LEN])
        self._ml_pk = public_key[ED_PK_LEN:]
        if not self._ml_pk:
            raise ValueError("public key has no ML-DSA-65 half")

    def verify_entry(self, entry: dict) -> bool:
        try:
            sig = base64.b64decode(entry["sig"], validate=True)
        except (KeyError, binascii.Error):
            return False
        if not sig.startswith(SIG_HDR):
            return False
        msg = canonical(entry)
        body = sig[len(SIG_HDR):]
        try:
            self._pk.verify(body[:ED_SIG_LEN], msg)
            ml_dsa_65.verify(self._ml_pk, msg, body[ED_SIG_LEN:])
            return True
        except Exception:
            return False

    def verify_chain(self, entries: list) -> bool:
        return all(self.verify_entry(e) for e in entries)
