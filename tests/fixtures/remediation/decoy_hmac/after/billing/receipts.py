"""Payment receipts: customers can check a receipt offline against our published keys.
Migrated by Aegis-PQC to a staged hybrid Ed25519 + ML-DSA-65 (FIPS 204) rollout: "sig" carries whatever the
rollout helper returns for AEGIS_PQC_SIGNATURE_MODE (read at every call), hex-encoded as before."""
import json

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from pqcrypto.sign import ml_dsa_65

from . import aegis_pqc_rollout as rollout


class ReceiptBook:
    def __init__(self):
        self._sk = Ed25519PrivateKey.generate()
        self._ml = None  # (public, secret) ML-DSA-65 key: created on first need, never on check

    def _ml_keypair(self):
        if self._ml is None:
            pk, sk = ml_dsa_65.keygen()
            self._ml = (bytes(pk), bytes(sk))
        return self._ml

    def pqc_public_key_bytes(self) -> bytes:
        return self._ml_keypair()[0]

    def issue(self, order_id: str, cents: int) -> dict:
        body = json.dumps({"order": order_id, "cents": cents}, sort_keys=True)
        sig = rollout.sign(rollout.mode(), body.encode(), lambda p: self._sk.sign(p),
                           lambda p: bytes(ml_dsa_65.sign(self._ml_keypair()[1], p)))
        return {"body": body, "sig": sig.hex()}

    def check(self, receipt: dict) -> bool:
        mode = rollout.mode()
        try:
            sig, msg = bytes.fromhex(receipt["sig"]), receipt["body"].encode()
        except Exception:
            return False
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
