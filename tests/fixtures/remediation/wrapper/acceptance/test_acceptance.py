"""Hidden acceptance tests (run by `aegis qualify`, never shown to the model). Public API and the existing
KeyStore entry only."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from auth.keystore import KeyStore
from auth.signer import Signer
import service

ML_DSA_65_SIG = 3309


def test_existing_identity_kept_and_tokens_survive_restart(tmp_path):
    store = KeyStore(str(tmp_path / "k.json"))
    key = Ed25519PrivateKey.generate()
    store.put("request-signing", key.private_bytes_raw())
    s = Signer(store)
    assert not s.verify(b"m", key.sign(b"m"))
    assert store.get("request-signing") == key.private_bytes_raw()
    tok = service.issue(s, {"sub": "alice"})
    assert service.check(Signer(store), tok) == {"sub": "alice"}


def test_classical_signature_from_the_stored_key_rejected(tmp_path):
    store = KeyStore(str(tmp_path / "k.json"))
    s = Signer(store)
    ed = Ed25519PrivateKey.from_private_bytes(store.get("request-signing"))
    assert not s.verify(b"m", ed.sign(b"m"))
    assert len(s.sign(b"m")) >= 64 + ML_DSA_65_SIG


def test_every_signature_byte_matters(tmp_path):
    s = Signer(KeyStore(str(tmp_path / "k.json")))
    sig = s.sign(b"m")
    for i in sorted(set(range(0, len(sig), 59)) | {len(sig) - 1}):
        t = bytearray(sig); t[i] ^= 0x01
        assert not s.verify(b"m", bytes(t)), f"flip at byte {i} accepted"
