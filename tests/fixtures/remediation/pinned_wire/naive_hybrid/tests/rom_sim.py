"""Bit-exact model of the boot ROM's update check (from the datasheet), used by the release tests."""
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def rom_accepts(fused_pk: bytes, update: bytes) -> bool:
    if len(update) <= 64:
        return False
    try:
        Ed25519PublicKey.from_public_bytes(fused_pk).verify(update[-64:], update[:-64])
        return True
    except Exception:
        return False
