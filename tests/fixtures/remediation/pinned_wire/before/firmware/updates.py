"""Firmware update packaging for the deployed sensor fleet.

Hardware facts (from the device datasheet):
- Devices check updates in a mask-programmed boot ROM. The ROM cannot be changed after manufacture.
- The ROM treats the last 64 bytes of an update as one Ed25519 signature over all bytes before it, and checks it
  against the 32-byte Ed25519 public key fused into the device at manufacture.
- An update the ROM rejects leaves the device unable to boot until it is returned to the factory.
"""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

SIG_LEN = 64


class UpdateSigner:
    def __init__(self, private_key: Ed25519PrivateKey):
        """private_key: the fleet key exported from the HSM; its public half is fused into every device."""
        self._sk = private_key

    def fused_public_key(self) -> bytes:
        return self._sk.public_key().public_bytes_raw()

    def package(self, image: bytes) -> bytes:
        return image + self._sk.sign(image)

    def preflight(self, update: bytes) -> bool:
        """Server-side check run before an update is published (same rule as the ROM)."""
        image, sig = update[:-SIG_LEN], update[-SIG_LEN:]
        try:
            self._sk.public_key().verify(sig, image)
            return True
        except Exception:
            return False
