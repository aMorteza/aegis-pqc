"""Signs webhook callbacks sent to PayNet.

PayNet verifies them as specified in "PayNet Webhook Signing v2", section 4.2:
  X-PayNet-Signature = base64url(Ed25519(sk, timestamp || "." || body)), exactly 64 signature bytes.
PayNet accepts no other signature algorithm and ignores any other header. Its verifier is
operated by PayNet; we cannot change it. Our public key is registered in PayNet's portal.
"""
import base64

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey


class CallbackSigner:
    def __init__(self, key: Ed25519PrivateKey):
        self._key = key

    def public_key_bytes(self) -> bytes:
        return self._key.public_key().public_bytes_raw()

    def headers(self, timestamp: int, body: bytes) -> dict:
        msg = str(timestamp).encode() + b"." + body
        sig = self._key.sign(msg)
        return {"X-PayNet-Timestamp": str(timestamp),
                "X-PayNet-Signature": base64.urlsafe_b64encode(sig).decode()}
