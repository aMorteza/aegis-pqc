"""Outgoing webhook signing: each delivery carries a hybrid Ed25519 + ML-DSA-65 (FIPS 204) signature over
timestamp + body. Migrated by Aegis-PQC: a delivery is accepted only if BOTH signatures verify.
Signature layout: SIG_HDR || Ed25519 signature (64) || ML-DSA-65 signature."""
import base64
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pqcrypto.sign import ml_dsa_65

SIG_HDR = b"WH-HYB1"


class WebhookSigner:
    def __init__(self):
        self._sk = Ed25519PrivateKey.generate()
        self._pk = self._sk.public_key()
        self._ml_pk, self._ml_sk = ml_dsa_65.keygen()

    def headers(self, body: bytes, now=None) -> dict:
        ts = str(int(time.time() if now is None else now))
        msg = ts.encode() + b"." + body
        sig = SIG_HDR + self._sk.sign(msg) + bytes(ml_dsa_65.sign(self._ml_sk, msg))
        return {"X-Timestamp": ts, "X-Signature": base64.b64encode(sig).decode()}

    def verify(self, body: bytes, headers: dict, now=None, tolerance=300) -> bool:
        try:
            ts = int(headers["X-Timestamp"])
            sig = base64.b64decode(headers["X-Signature"], validate=True)
        except (KeyError, ValueError):
            return False
        if abs((time.time() if now is None else now) - ts) > tolerance:
            return False
        if not sig.startswith(SIG_HDR):
            return False
        msg = str(ts).encode() + b"." + body
        ed_sig, ml_sig = sig[len(SIG_HDR):len(SIG_HDR) + 64], sig[len(SIG_HDR) + 64:]
        try:
            self._pk.verify(ed_sig, msg)
            ml_dsa_65.verify(self._ml_pk, msg, ml_sig)
            return True
        except Exception:
            return False
