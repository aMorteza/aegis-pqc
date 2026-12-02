"""Session-key agreement for the sync channel.

The server publishes a static X25519 public bundle; a client derives a 32-byte session key from an ephemeral
X25519 exchange and sends the transcript; the server derives the same key from the transcript."""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

INFO = b"sync-channel v1"


def _derive(shared: bytes, transcript: bytes) -> bytes:
    return HKDF(hashes.SHA256(), 32, salt=None, info=INFO + transcript).derive(shared)


class Endpoint:
    def __init__(self):
        self._sk = X25519PrivateKey.generate()

    def public_bundle(self) -> bytes:
        """Opaque public material clients need to connect."""
        return self._sk.public_key().public_bytes_raw()

    @staticmethod
    def initiate(peer_bundle: bytes) -> tuple[bytes, bytes]:
        """Client side: (transcript to send, session key)."""
        eph = X25519PrivateKey.generate()
        shared = eph.exchange(X25519PublicKey.from_public_bytes(peer_bundle))
        transcript = eph.public_key().public_bytes_raw()
        return transcript, _derive(shared, transcript)

    def accept(self, transcript: bytes) -> bytes:
        """Server side: session key for a client transcript."""
        shared = self._sk.exchange(X25519PublicKey.from_public_bytes(transcript))
        return _derive(shared, transcript)
