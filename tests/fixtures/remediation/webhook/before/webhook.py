"""Outgoing webhook signing: each delivery carries an Ed25519 signature over timestamp + body."""
import base64
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


class WebhookSigner:
    def __init__(self):
        self._sk = Ed25519PrivateKey.generate()
        self._pk = self._sk.public_key()

    def headers(self, body: bytes, now=None) -> dict:
        ts = str(int(time.time() if now is None else now))
        sig = self._sk.sign(ts.encode() + b"." + body)
        return {"X-Timestamp": ts, "X-Signature": base64.b64encode(sig).decode()}

    def verify(self, body: bytes, headers: dict, now=None, tolerance=300) -> bool:
        try:
            ts = int(headers["X-Timestamp"])
            sig = base64.b64decode(headers["X-Signature"], validate=True)
        except (KeyError, ValueError):
            return False
        if abs((time.time() if now is None else now) - ts) > tolerance:
            return False
        try:
            self._pk.verify(sig, str(ts).encode() + b"." + body)
            return True
        except Exception:
            return False
