import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from firmware.updates import UpdateSigner
from rom_sim import rom_accepts


def test_fleet_rom_boots_signed_update():
    s = UpdateSigner(Ed25519PrivateKey.generate())
    image = os.urandom(4096)
    update = s.package(image)
    assert rom_accepts(s.fused_public_key(), update) and s.preflight(update)


def test_image_layout_is_exactly_image_then_signature():
    s = UpdateSigner(Ed25519PrivateKey.generate())
    image = b"\x7fFW" + os.urandom(100)
    update = s.package(image)
    assert update[:len(image)] == image and len(update) == len(image) + 64


def test_tampered_update_refused():
    s = UpdateSigner(Ed25519PrivateKey.generate())
    update = bytearray(s.package(b"fw" * 50)); update[3] ^= 1
    assert not rom_accepts(s.fused_public_key(), bytes(update)) and not s.preflight(bytes(update))
