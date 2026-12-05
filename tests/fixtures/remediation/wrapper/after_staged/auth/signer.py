"""Request signer backed by a persisted Ed25519 key, migrated by Aegis-PQC to a staged hybrid Ed25519 + ML-DSA-65
(FIPS 204) rollout: AEGIS_PQC_SIGNATURE_MODE (read at every call) decides the signature kind and which kinds
verify. The ML-DSA-65 keypair lives in the same KeyStore as the Ed25519 key (`<key_id>.ml-dsa-65.pk` / `.sk`) and
is created there on first need only (hybrid signing or pqc_public_key_bytes), never when verifying."""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pqcrypto.sign import ml_dsa_65

from . import aegis_pqc_rollout as rollout


class Signer:
    def __init__(self, store, key_id="request-signing"):
        raw = store.get(key_id)
        if raw is None:
            raw = Ed25519PrivateKey.generate().private_bytes_raw()
            store.put(key_id, raw)
        self._sk = Ed25519PrivateKey.from_private_bytes(raw)
        self._pk = self._sk.public_key()
        self._store, self._ml_id = store, key_id + ".ml-dsa-65"
        self._ml = None  # (public, secret): loaded or created on first need

    def _stored_ml(self):
        pk, sk = self._store.get(self._ml_id + ".pk"), self._store.get(self._ml_id + ".sk")
        return (pk, sk) if pk is not None and sk is not None else None

    def _ml_keypair(self):
        if self._ml is None:
            self._ml = self._stored_ml()
        if self._ml is None:
            pk, sk = ml_dsa_65.keygen()
            self._store.put(self._ml_id + ".pk", bytes(pk))
            self._store.put(self._ml_id + ".sk", bytes(sk))
            self._ml = (bytes(pk), bytes(sk))
        return self._ml

    def public_key(self) -> bytes:
        return self._pk.public_bytes_raw()

    def pqc_public_key_bytes(self) -> bytes:
        return self._ml_keypair()[0]

    def sign(self, payload: bytes) -> bytes:
        return rollout.sign(rollout.mode(), payload, lambda p: self._sk.sign(p),
                            lambda p: bytes(ml_dsa_65.sign(self._ml_keypair()[1], p)))

    def verify(self, payload: bytes, signature: bytes) -> bool:
        mode = rollout.mode()
        pqc_pk = None
        if mode != "classical":
            if self._ml is None:
                self._ml = self._stored_ml()  # read only: verifying never creates a key
            pqc_pk = self._ml[0] if self._ml is not None else rollout.peer_pqc_key(self.public_key())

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
        return rollout.verify(mode, payload, signature, verify_classical, verify_pqc if pqc_pk else None)
