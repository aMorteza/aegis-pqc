from hashlib import md5 as _digest

import cryptography.hazmat.primitives.asymmetric.rsa as rsa_mod

from .pinning import pinned_ca


def archive_key(blob: bytes) -> str:
    return _digest(blob).hexdigest()


def legacy_keypair():
    return rsa_mod.generate_private_key(public_exponent=65537, key_size=2048)


def ca_bundle() -> bytes:
    return pinned_ca()
