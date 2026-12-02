"""Algorithm registry: the configured name selects the signer implementation."""
import hashlib
import hmac

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from . import settings


class Ed25519Signer:
    name = "ed25519"

    def __init__(self):
        self._sk = Ed25519PrivateKey.generate()

    def sign(self, msg: bytes) -> bytes:
        return self._sk.sign(msg)

    def verify(self, msg: bytes, sig: bytes) -> bool:
        try:
            self._sk.public_key().verify(sig, msg)
            return True
        except Exception:
            return False


class HmacSha256Signer:
    """Shared-secret MAC for intra-cluster messages (symmetric; key held by both ends)."""
    name = "hmac-sha256"

    def __init__(self, key: bytes):
        self._key = key

    def sign(self, msg: bytes) -> bytes:
        return hmac.new(self._key, msg, hashlib.sha256).digest()

    def verify(self, msg: bytes, sig: bytes) -> bool:
        return hmac.compare_digest(self.sign(msg), sig)


ALGORITHMS = {cls.name: cls for cls in (Ed25519Signer, HmacSha256Signer)}


def make_signer(name: str | None = None, **kwargs):
    name = name or settings.ALGORITHM
    if name not in ALGORITHMS:
        raise ValueError(f"unknown signing algorithm: {name}")
    return ALGORITHMS[name](**kwargs)
