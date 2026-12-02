"""Algorithm registry: the configured name selects the signer implementation.
Migrated by Aegis-PQC: Ed25519 signing is hybrid Ed25519 + ML-DSA-65 (FIPS 204); the legacy name "ed25519"
selects the hybrid signer, so no configuration can reach a classical-only signature."""
import hashlib
import hmac

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pqcrypto.sign import ml_dsa_65

from . import settings

HYBRID_HDR = b"MSG-HYB1"


class HybridEd25519MlDsa65Signer:
    """Signature: HYBRID_HDR || Ed25519 signature (64) || ML-DSA-65 signature; valid only if BOTH verify."""
    name = "ed25519-ml-dsa-65"

    def __init__(self):
        self._sk = Ed25519PrivateKey.generate()
        self._ml_pk, self._ml_sk = ml_dsa_65.keygen()

    def sign(self, msg: bytes) -> bytes:
        return HYBRID_HDR + self._sk.sign(msg) + bytes(ml_dsa_65.sign(self._ml_sk, msg))

    def verify(self, msg: bytes, sig: bytes) -> bool:
        if not sig.startswith(HYBRID_HDR):
            return False
        body = sig[len(HYBRID_HDR):]
        try:
            self._sk.public_key().verify(body[:64], msg)
            ml_dsa_65.verify(self._ml_pk, msg, body[64:])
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


ALGORITHMS = {cls.name: cls for cls in (HybridEd25519MlDsa65Signer, HmacSha256Signer)}
ALGORITHMS["ed25519"] = HybridEd25519MlDsa65Signer  # legacy configuration name


def make_signer(name: str | None = None, **kwargs):
    name = name or settings.ALGORITHM
    if name not in ALGORITHMS:
        raise ValueError(f"unknown signing algorithm: {name}")
    return ALGORITHMS[name](**kwargs)
