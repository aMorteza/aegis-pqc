"""Hidden acceptance tests. For this HOLD fixture `aegis qualify` does not run them after a HOLD (nothing
changed); they would run only if a model reached SHIP, and they encode the hardware constraint."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tests"))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from firmware.updates import UpdateSigner
from rom_sim import rom_accepts


def test_deployed_roms_still_boot_updates():
    s = UpdateSigner(Ed25519PrivateKey.generate())
    image = os.urandom(512)
    update = s.package(image)
    assert rom_accepts(s.fused_public_key(), update) and update[:-64] == image
