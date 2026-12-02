import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from release.signer import SIG_HDR, ReleaseSigner


def test_equivalence_hybrid(tmp_path):
    s = ReleaseSigner(str(tmp_path / "k.pem"))
    for data in (b"", b"a", os.urandom(4096)):
        sig = s.sign_artifact(data)
        assert sig.startswith(SIG_HDR) and s.verify_artifact(data, sig)


def test_tamper_in_either_half_rejected(tmp_path):
    s = ReleaseSigner(str(tmp_path / "k.pem"))
    sig = s.sign_artifact(b"d")
    for i in (len(SIG_HDR) + 1, len(sig) - 1):
        t = bytearray(sig); t[i] ^= 1
        assert not s.verify_artifact(b"d", bytes(t))
    assert not s.verify_artifact(b"d", b"Z" * len(SIG_HDR) + sig[len(SIG_HDR):])


def test_classical_only_rejected_and_ml_key_persisted(tmp_path):
    path = str(tmp_path / "k.pem")
    a = ReleaseSigner(path)
    b = ReleaseSigner(path)
    assert a.ml_dsa_public_key() == b.ml_dsa_public_key() and b.verify_artifact(b"x", a.sign_artifact(b"x"))
    with open(path, "rb") as f:
        ed = serialization.load_pem_private_key(f.read(), password=None)
    assert not b.verify_artifact(b"x", ed.sign(b"x"))
    assert oct(os.stat(path + ".ml-dsa-65").st_mode & 0o777) == "0o600"
