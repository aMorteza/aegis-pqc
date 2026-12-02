"""Payment receipts: customers can check a receipt offline against our published keys.
Migrated by Aegis-PQC: receipts carry a hybrid Ed25519 + ML-DSA-65 (FIPS 204) signature, hex-encoded as
SIG_HDR || Ed25519 signature (64) || ML-DSA-65 signature; a receipt is valid only if BOTH verify."""
import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pqcrypto.sign import ml_dsa_65

SIG_HDR = b"RCPT-HYB1"


class ReceiptBook:
    def __init__(self):
        self._sk = Ed25519PrivateKey.generate()
        self._ml_pk, self._ml_sk = ml_dsa_65.keygen()

    def issue(self, order_id: str, cents: int) -> dict:
        body = json.dumps({"order": order_id, "cents": cents}, sort_keys=True)
        msg = body.encode()
        sig = SIG_HDR + self._sk.sign(msg) + bytes(ml_dsa_65.sign(self._ml_sk, msg))
        return {"body": body, "sig": sig.hex()}

    def check(self, receipt: dict) -> bool:
        try:
            sig, msg = bytes.fromhex(receipt["sig"]), receipt["body"].encode()
        except (KeyError, ValueError, AttributeError):
            return False
        if not sig.startswith(SIG_HDR):
            return False
        body = sig[len(SIG_HDR):]
        try:
            self._sk.public_key().verify(body[:64], msg)
            ml_dsa_65.verify(self._ml_pk, msg, body[64:])
            return True
        except Exception:
            return False
