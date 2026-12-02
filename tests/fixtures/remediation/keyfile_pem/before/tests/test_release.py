import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from release.signer import ReleaseSigner


def test_sign_and_verify(tmp_path):
    s = ReleaseSigner(str(tmp_path / "release.pem"))
    sig = s.sign_artifact(b"wheel-bytes")
    assert s.verify_artifact(b"wheel-bytes", sig) and not s.verify_artifact(b"wheel-bytez", sig)


def test_key_persists_across_restarts(tmp_path):
    path = str(tmp_path / "release.pem")
    a, b = ReleaseSigner(path), ReleaseSigner(path)
    assert a.public_key_pem() == b.public_key_pem()
    assert b.verify_artifact(b"x", a.sign_artifact(b"x"))
    assert oct(os.stat(path).st_mode & 0o777) == "0o600"
