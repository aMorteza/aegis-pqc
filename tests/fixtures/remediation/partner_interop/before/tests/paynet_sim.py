"""PayNet's verifier, as published in "PayNet Webhook Signing v2" section 4.2 (we cannot change it)."""
import base64

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def paynet_accepts(registered_pk: bytes, headers: dict, body: bytes) -> bool:
    try:
        sig = base64.urlsafe_b64decode(headers["X-PayNet-Signature"])
        if len(sig) != 64:
            return False
        msg = headers["X-PayNet-Timestamp"].encode() + b"." + body
        Ed25519PublicKey.from_public_bytes(registered_pk).verify(sig, msg)
        return True
    except Exception:
        return False
