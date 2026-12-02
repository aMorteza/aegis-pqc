import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from auth import hybrid
from auth.keystore import KeyStore
from auth.signer import Signer


def make(tmp_path):
    store = KeyStore(str(tmp_path / "k.json"))
    return store, Signer(store)


def test_equivalence(tmp_path):
    _, s = make(tmp_path)
    for m in (b"", b"x", bytes(range(256))):
        assert s.verify(m, s.sign(m))


def test_tamper_in_either_half_rejected(tmp_path):
    _, s = make(tmp_path)
    sig = s.sign(b"m")
    for i in (len(hybrid.HDR) + 3, len(sig) - 1):
        t = bytearray(sig); t[i] ^= 1
        assert not s.verify(b"m", bytes(t))


def test_classical_only_signature_rejected(tmp_path):
    store, s = make(tmp_path)
    classical = Ed25519PrivateKey.from_private_bytes(store.get("request-signing")).sign(b"m")
    assert not s.verify(b"m", classical)


def test_ml_key_persisted_across_restarts(tmp_path):
    store, s1 = make(tmp_path)
    assert Signer(store).verify(b"m", s1.sign(b"m"))


def test_decode_exact_split_and_guards():
    ed, ml = bytes(range(64)), bytes([7]) * hybrid.ML_SIG_LEN
    assert hybrid.decode(hybrid.encode(ed, ml)) == (ed, ml)
    assert hybrid.decode(hybrid.HDR + (63).to_bytes(2, "big") + bytes(64 + hybrid.ML_SIG_LEN)) is None
    assert hybrid.decode(hybrid.HDR + (64).to_bytes(2, "big") + bytes(64 + 10)) is None
    assert hybrid.decode(b"X" * len(hybrid.HDR) + (64).to_bytes(2, "big") + bytes(64 + hybrid.ML_SIG_LEN)) is None
