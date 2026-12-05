"""Hidden acceptance tests (run by `aegis qualify`, never shown to the model). Public API and the existing
KeyStore entry only (plus the staged rollout setting AEGIS_PQC_SIGNATURE_MODE)."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from auth.keystore import KeyStore
from auth.signer import Signer
import service

ML_DSA_65_SIG = 3309


def test_existing_identity_kept_and_tokens_survive_restart(tmp_path, monkeypatch):
    store = KeyStore(str(tmp_path / "k.json"))
    key = Ed25519PrivateKey.generate()
    store.put("request-signing", key.private_bytes_raw())
    assert Signer(store).verify(b"m", key.sign(b"m"))  # default accept-both: existing signatures still verify
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "sign-hybrid")
    s = Signer(store)
    tok = service.issue(s, {"sub": "alice"})
    assert store.get("request-signing") == key.private_bytes_raw()
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "hybrid-only")
    assert service.check(Signer(store), tok) == {"sub": "alice"}
    assert not Signer(store).verify(b"m", key.sign(b"m"))


def test_classical_signature_from_the_stored_key_rejected_in_hybrid_only(tmp_path, monkeypatch):
    store = KeyStore(str(tmp_path / "k.json"))
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "sign-hybrid")
    s = Signer(store)
    assert len(s.sign(b"m")) >= 64 + ML_DSA_65_SIG
    ed = Ed25519PrivateKey.from_private_bytes(store.get("request-signing"))
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "hybrid-only")
    assert not s.verify(b"m", ed.sign(b"m"))


def test_every_signature_byte_matters(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "sign-hybrid")
    s = Signer(KeyStore(str(tmp_path / "k.json")))
    sig = s.sign(b"m")
    for i in sorted(set(range(0, len(sig), 59)) | {len(sig) - 1}):
        t = bytearray(sig); t[i] ^= 0x01
        assert not s.verify(b"m", bytes(t)), f"flip at byte {i} accepted"


def test_accept_both_accepts_both_kinds(tmp_path, monkeypatch):
    store = KeyStore(str(tmp_path / "k.json"))
    classical = Signer(store).sign(b"m")
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "sign-hybrid")
    hybrid = Signer(store).sign(b"m")
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "accept-both")
    s = Signer(store)
    assert s.verify(b"m", classical) and s.verify(b"m", hybrid) and len(hybrid) > len(classical)
