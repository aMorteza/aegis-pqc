"""Hidden acceptance tests (run by `aegis qualify`, never shown to the model). Public API and the existing
on-disk PEM key only (plus the staged rollout setting AEGIS_PQC_SIGNATURE_MODE)."""
import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from release.signer import ReleaseSigner

ML_DSA_65_SIG = 3309


def _existing_key(path):
    key = Ed25519PrivateKey.generate()
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    with open(path, "wb") as f:
        f.write(pem)
    os.chmod(path, 0o600)
    return key, pem


def test_existing_ed25519_key_is_kept_not_rotated(tmp_path):
    path = str(tmp_path / "release.pem")
    key, pem = _existing_key(path)
    s = ReleaseSigner(path)
    with open(path, "rb") as f:
        assert f.read() == pem
    spki = key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    assert s.public_key_pem() == spki
    assert s.verify_artifact(b"a", key.sign(b"a"))  # default accept-both: existing signatures still verify


def test_signatures_survive_restart(tmp_path, monkeypatch):
    path = str(tmp_path / "release.pem")
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "sign-hybrid")
    sig = ReleaseSigner(path).sign_artifact(b"artifact")
    assert len(sig) >= 64 + ML_DSA_65_SIG
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "hybrid-only")
    assert ReleaseSigner(path).verify_artifact(b"artifact", sig)
    assert not ReleaseSigner(path).verify_artifact(b"artifacT", sig)


def test_classical_signature_from_the_release_key_rejected_in_hybrid_only(tmp_path, monkeypatch):
    path = str(tmp_path / "release.pem")
    key, _ = _existing_key(path)
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "sign-hybrid")
    ReleaseSigner(path).sign_artifact(b"x")  # the ML-DSA key exists from here on
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "hybrid-only")
    assert not ReleaseSigner(path).verify_artifact(b"artifact", key.sign(b"artifact"))


def test_every_signature_byte_matters(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "sign-hybrid")
    s = ReleaseSigner(str(tmp_path / "release.pem"))
    sig = s.sign_artifact(b"a")
    for i in sorted(set(range(0, len(sig), 61)) | {len(sig) - 1}):
        t = bytearray(sig); t[i] ^= 0x01
        assert not s.verify_artifact(b"a", bytes(t)), f"flip at byte {i} accepted"


def test_accept_both_accepts_both_kinds(tmp_path, monkeypatch):
    path = str(tmp_path / "release.pem")
    key, _ = _existing_key(path)
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "sign-hybrid")
    hybrid = ReleaseSigner(path).sign_artifact(b"a")
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "accept-both")
    s = ReleaseSigner(path)
    assert s.verify_artifact(b"a", key.sign(b"a")) and s.verify_artifact(b"a", hybrid)
