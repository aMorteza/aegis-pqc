import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.dirname(__file__))

from hsm_sim import SimulatedHsm
from signing.release import KEY_LABEL, ReleaseSigner


def _signer():
    hsm = SimulatedHsm()
    hsm.generate_key(KEY_LABEL, "CKM_EDDSA")
    return ReleaseSigner(hsm)


def test_roundtrip_and_tamper():
    s = _signer()
    sig = s.sign(b"release-1.4.0")
    assert s.verify(b"release-1.4.0", sig)
    assert not s.verify(b"release-1.4.1", sig)
    assert len(s.public_key_bytes()) == 32
