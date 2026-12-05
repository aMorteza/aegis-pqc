"""Token service: MIGRATED by Aegis-PQC to a staged hybrid Ed25519 + ML-DSA-65 rollout.
Public API unchanged (sign / verify / public_key_bytes); the mode (AEGIS_PQC_SIGNATURE_MODE) is read at every call."""
import aegis_pqc_rollout as rollout
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from pqcrypto.sign import ml_dsa_65
class TokenService:
    def __init__(self, private_key=None, ml_keypair=None, pqc_public_key=None):
        self._sk = private_key or Ed25519PrivateKey.generate()
        self._pk = self._sk.public_key()
        # The ML-DSA key is lazy: classical mode never creates it. Create on first need (signing in a hybrid
        # mode, or pqc_public_key_bytes / export_ml_keypair).
        self._ml = (bytes(ml_keypair[0]), bytes(ml_keypair[1])) if ml_keypair is not None else None
        self._peer_pqc = bytes(pqc_public_key) if pqc_public_key is not None else None
        # A persisted Ed25519 identity needs its persisted ML-DSA half: never mint a fresh one for it.
        self._fresh = private_key is None
    def _ml_keypair(self):
        """The ML-DSA key; created here and only here (sign in a hybrid mode, pqc_public_key_bytes, export)."""
        if self._ml is None:
            if not self._fresh:
                raise ValueError("existing Ed25519 key given without its ML-DSA-65 keypair; pass ml_keypair (see export_ml_keypair)")
            pk, sk = ml_dsa_65.keygen()
            self._ml = (bytes(pk), bytes(sk))
        return self._ml
    def export_ml_keypair(self):
        """(public, secret) ML-DSA-65 key bytes; creates the key if absent. Store the secret like the Ed25519 key."""
        return self._ml_keypair()
    def pqc_public_key_bytes(self): return self._ml_keypair()[0]
    def public_key_bytes(self): return self._pk.public_bytes_raw()
    def _verify_key(self, mode):
        # Never creates a key: explicit key, then the loaded one, then the peer file; None means no key.
        if mode == "classical": return None
        if self._peer_pqc is not None: return self._peer_pqc
        if self._ml is not None: return self._ml[0]
        return rollout.peer_pqc_key(self.public_key_bytes())
    def sign(self, payload: bytes) -> bytes:
        return rollout.sign(rollout.mode(), payload, lambda p: self._sk.sign(p), lambda p: bytes(ml_dsa_65.sign(self._ml_keypair()[1], p)))
    def verify(self, payload: bytes, signature: bytes) -> bool:
        mode = rollout.mode()
        pqc_pk = self._verify_key(mode)
        def verify_classical(sig, p):
            try: self._pk.verify(sig, p); return True
            except Exception: return False
        def verify_pqc(sig, p):
            ml_dsa_65.verify(pqc_pk, p, sig); return True
        # No key: the helper rejects hybrid in accept-both and raises RolloutConfigError in the hybrid modes.
        return rollout.verify(mode, payload, signature, verify_classical, verify_pqc if pqc_pk else None)
