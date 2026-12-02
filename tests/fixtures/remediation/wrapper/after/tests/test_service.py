import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from auth.keystore import KeyStore
from auth.signer import Signer
import service


def test_roundtrip(tmp_path):
    s = Signer(KeyStore(str(tmp_path / "k.json")))
    assert service.check(s, service.issue(s, {"sub": "alice"})) == {"sub": "alice"}


def test_tamper_rejected(tmp_path):
    s = Signer(KeyStore(str(tmp_path / "k.json")))
    b, sig = service.issue(s, {"sub": "alice"}).split(".")
    forged = service.issue(s, {"sub": "mallory"}).split(".")[0] + "." + sig
    assert service.check(s, forged) is None


def test_tokens_survive_restart(tmp_path):
    store = KeyStore(str(tmp_path / "k.json"))
    token = service.issue(Signer(store), {"sub": "alice"})
    assert service.check(Signer(store), token) == {"sub": "alice"}
