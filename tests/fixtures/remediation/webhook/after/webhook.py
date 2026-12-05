"""Outgoing webhook signing: each delivery carries a signature over timestamp + body in X-Signature.
Migrated by Aegis-PQC to a staged hybrid Ed25519 + ML-DSA-65 (FIPS 204) rollout: the mode
(AEGIS_PQC_SIGNATURE_MODE, read at every call) decides whether X-Signature carries Ed25519 or the hybrid
encoding, and which kinds verify. The ML-DSA key is created on first need only."""
import base64
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pqcrypto.sign import ml_dsa_65

import aegis_pqc_rollout as rollout


class WebhookSigner:
    def __init__(self):
        self._sk = Ed25519PrivateKey.generate()
        self._pk = self._sk.public_key()
        self._ml = None  # (public, secret) ML-DSA-65 key: created on first need, never on verify

    def _ml_keypair(self):
        if self._ml is None:
            pk, sk = ml_dsa_65.keygen()
            self._ml = (bytes(pk), bytes(sk))
        return self._ml

    def pqc_public_key_bytes(self) -> bytes:
        return self._ml_keypair()[0]

    def headers(self, body: bytes, now=None) -> dict:
        ts = str(int(time.time() if now is None else now))
        sig = rollout.sign(rollout.mode(), ts.encode() + b"." + body, lambda p: self._sk.sign(p),
                           lambda p: bytes(ml_dsa_65.sign(self._ml_keypair()[1], p)))
        return {"X-Timestamp": ts, "X-Signature": base64.b64encode(sig).decode()}

    def verify(self, body: bytes, headers: dict, now=None, tolerance=300) -> bool:
        mode = rollout.mode()
        try:
            ts = int(headers["X-Timestamp"])
            sig = base64.b64decode(headers["X-Signature"], validate=True)
        except (KeyError, ValueError):
            return False
        if abs((time.time() if now is None else now) - ts) > tolerance:
            return False
        pqc_pk = None
        if mode != "classical":
            pqc_pk = self._ml[0] if self._ml is not None else rollout.peer_pqc_key(self._pk.public_bytes_raw())

        def verify_classical(s, p):
            try:
                self._pk.verify(s, p)
                return True
            except Exception:
                return False

        def verify_pqc(s, p):
            ml_dsa_65.verify(pqc_pk, p, s)
            return True

        # No key: the helper rejects hybrid in accept-both and raises RolloutConfigError in the hybrid modes.
        return rollout.verify(mode, str(ts).encode() + b"." + body, sig, verify_classical,
                              verify_pqc if pqc_pk else None)
