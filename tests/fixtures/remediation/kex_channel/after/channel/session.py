"""Session-key agreement for the sync channel, migrated by Aegis-PQC to hybrid X25519 + ML-KEM-768 (FIPS 203).

Public bundle: X25519 public key (32) || ML-KEM-768 encapsulation key (1184).
Transcript:    TRANSCRIPT_HDR || ephemeral X25519 public key (32) || ML-KEM-768 ciphertext (1088).
Session key:   HKDF-SHA256(ML-KEM secret || X25519 secret, info = INFO || transcript || server X25519 key).
The classical-only (32-byte) transcript is no longer accepted."""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from pqcrypto.kem import ml_kem_768

INFO = b"sync-channel v2 hybrid"
TRANSCRIPT_HDR = b"SYNC-HYB1"


def _derive(ml_ss: bytes, x_shared: bytes, transcript: bytes, server_x_pk: bytes) -> bytes:
    return HKDF(hashes.SHA256(), 32, salt=None, info=INFO + transcript + server_x_pk).derive(ml_ss + x_shared)


class Endpoint:
    def __init__(self):
        self._sk = X25519PrivateKey.generate()
        self._ml_pk, self._ml_sk = ml_kem_768.keygen()

    def public_bundle(self) -> bytes:
        """Opaque public material clients need to connect."""
        return self._sk.public_key().public_bytes_raw() + bytes(self._ml_pk)

    @staticmethod
    def initiate(peer_bundle: bytes) -> tuple[bytes, bytes]:
        """Client side: (transcript to send, session key)."""
        server_x_pk, server_ml_pk = peer_bundle[:32], peer_bundle[32:]
        eph = X25519PrivateKey.generate()
        x_shared = eph.exchange(X25519PublicKey.from_public_bytes(server_x_pk))
        ct, ml_ss = ml_kem_768.encaps(server_ml_pk)
        transcript = TRANSCRIPT_HDR + eph.public_key().public_bytes_raw() + bytes(ct)
        return transcript, _derive(bytes(ml_ss), x_shared, transcript, server_x_pk)

    def accept(self, transcript: bytes) -> bytes:
        """Server side: session key for a client transcript."""
        if not transcript.startswith(TRANSCRIPT_HDR):
            raise ValueError("not a hybrid sync-channel transcript")
        body = transcript[len(TRANSCRIPT_HDR):]
        x_shared = self._sk.exchange(X25519PublicKey.from_public_bytes(body[:32]))
        ml_ss = ml_kem_768.decaps(self._ml_sk, body[32:])
        return _derive(bytes(ml_ss), x_shared, transcript, self._sk.public_key().public_bytes_raw())
