"""Algorithm registry: the configured name selects the signer implementation.
Migrated by Aegis-PQC to a staged hybrid Ed25519 + ML-DSA-65 (FIPS 204) rollout: "ed25519" signs and verifies
through the rollout helper, so AEGIS_PQC_SIGNATURE_MODE (read at every call) decides the signature kind. In
sign-hybrid and hybrid-only no configuration reaches a classical-only signature."""
import hashlib
import hmac

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pqcrypto.sign import ml_dsa_65

from . import aegis_pqc_rollout as rollout
from . import settings


class Ed25519Signer:
    name = "ed25519"

    def __init__(self):
        self._sk = Ed25519PrivateKey.generate()
        self._ml = None  # (public, secret) ML-DSA-65 key: created on first need, never on verify

    def _ml_keypair(self):
        if self._ml is None:
            pk, sk = ml_dsa_65.keygen()
            self._ml = (bytes(pk), bytes(sk))
        return self._ml

    def pqc_public_key_bytes(self) -> bytes:
        return self._ml_keypair()[0]

    def sign(self, msg: bytes) -> bytes:
        return rollout.sign(rollout.mode(), msg, lambda p: self._sk.sign(p),
                            lambda p: bytes(ml_dsa_65.sign(self._ml_keypair()[1], p)))

    def verify(self, msg: bytes, sig: bytes) -> bool:
        mode = rollout.mode()
        pk = self._sk.public_key()
        pqc_pk = None
        if mode != "classical":
            pqc_pk = self._ml[0] if self._ml is not None else rollout.peer_pqc_key(pk.public_bytes_raw())

        def verify_classical(s, p):
            try:
                pk.verify(s, p)
                return True
            except Exception:
                return False

        def verify_pqc(s, p):
            ml_dsa_65.verify(pqc_pk, p, s)
            return True

        # No key: the helper rejects hybrid in accept-both and raises RolloutConfigError in the hybrid modes.
        return rollout.verify(mode, msg, sig, verify_classical, verify_pqc if pqc_pk else None)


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
