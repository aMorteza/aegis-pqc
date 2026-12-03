"""Webhook signatures for partner banks (libsodium via PyNaCl)."""
import nacl.signing
from nacl.encoding import HexEncoder
from nacl.exceptions import BadSignatureError


class WebhookSigner:
    def __init__(self, seed: bytes | None = None):
        self._sk = nacl.signing.SigningKey(seed) if seed else nacl.signing.SigningKey.generate()

    @property
    def public_hex(self) -> str:
        return self._sk.verify_key.encode(encoder=HexEncoder).decode()

    def sign(self, body: bytes) -> bytes:
        return self._sk.sign(body).signature


def check_partner(public_hex: str, body: bytes, sig: bytes) -> bool:
    vk = nacl.signing.VerifyKey(public_hex, encoder=HexEncoder)
    try:
        vk.verify(body, sig)
        return True
    except BadSignatureError:
        # Error text intentionally vague: "bad ed25519 signature" leaked key hints.
        return False
