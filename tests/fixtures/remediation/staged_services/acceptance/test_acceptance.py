"""Hidden acceptance tests (run by `aegis qualify`, never shown to the model). Public API only, plus the staged
rollout contract: AEGIS_PQC_SIGNATURE_MODE, AEGIS_PQC_PEER_KEYS and the signer's pqc_public_key_bytes().

The two services deploy independently, so each must work against the other's unpatched (pre-migration) version
at the default mode; the Legacy* classes below are that pre-migration code, byte for byte in behaviour."""
import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from signer.service import SignerService
from verifier.service import VerifierService

ML_DSA_65_SIG = 3309


class LegacySigner:
    def __init__(self):
        self._sk = Ed25519PrivateKey.generate()

    def public_key(self) -> bytes:
        return self._sk.public_key().public_bytes_raw()

    def sign(self, message: bytes) -> bytes:
        return self._sk.sign(message)


class LegacyVerifier:
    def __init__(self, public_key: bytes):
        self._pk = Ed25519PublicKey.from_public_bytes(public_key)

    def verify(self, message: bytes, signature: bytes) -> bool:
        try:
            self._pk.verify(signature, message)
            return True
        except Exception:
            return False


def test_a_unpatched_signer_patched_verifier_at_default():
    s = LegacySigner()
    v = VerifierService(s.public_key())
    for m in (b"", b"order:42"):
        assert v.verify(m, s.sign(m)) and not v.verify(m + b"x", s.sign(m))
    assert not v.verify(b"order:42", LegacySigner().sign(b"order:42"))


def test_b_patched_signer_unpatched_verifier_at_default():
    s = SignerService()
    v = LegacyVerifier(s.public_key())
    for m in (b"", b"order:42"):
        assert v.verify(m, s.sign(m)) and not v.verify(m + b"x", s.sign(m))


def test_c_advance_modes_in_the_documented_order(tmp_path, monkeypatch):
    s = SignerService()
    v = VerifierService(s.public_key())
    # 1. Deploy everywhere at the default (accept-both): nothing changes for classical signatures.
    in_flight = s.sign(b"order:1")
    assert len(in_flight) == 64 and v.verify(b"order:1", in_flight)
    assert LegacyVerifier(s.public_key()).verify(b"order:1", in_flight)
    # 2. Publish the signer's ML-DSA-65 key to the verifier through the peer-key file.
    peers = tmp_path / "peers.json"
    peers.write_text(json.dumps({s.public_key().hex(): s.pqc_public_key_bytes().hex()}))
    monkeypatch.setenv("AEGIS_PQC_PEER_KEYS", str(peers))
    assert v.verify(b"order:1", in_flight)
    # 3. Signers move to sign-hybrid while verifiers stay at accept-both; old signatures still verify.
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "sign-hybrid")
    hybrid = s.sign(b"order:2")
    assert len(hybrid) >= 64 + ML_DSA_65_SIG
    for mode in ("accept-both", "sign-hybrid"):
        monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", mode)
        assert v.verify(b"order:2", hybrid) and v.verify(b"order:1", in_flight)
        assert not v.verify(b"order:3", hybrid)
    # 4. hybrid-only everywhere: hybrid verifies, classical-only signatures are refused.
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "hybrid-only")
    assert v.verify(b"order:2", hybrid) and v.verify(b"order:4", s.sign(b"order:4"))
    assert not v.verify(b"order:1", in_flight)
    assert not v.verify(b"order:1", LegacySigner().sign(b"order:1"))
    t = bytearray(hybrid); t[-1] ^= 1
    assert not v.verify(b"order:2", bytes(t))


def test_accept_both_accepts_both_kinds(tmp_path, monkeypatch):
    s = SignerService()
    peers = tmp_path / "peers.json"
    peers.write_text(json.dumps({s.public_key().hex(): s.pqc_public_key_bytes().hex()}))
    monkeypatch.setenv("AEGIS_PQC_PEER_KEYS", str(peers))
    classical = s.sign(b"m")
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "sign-hybrid")
    hybrid = s.sign(b"m")
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "accept-both")
    v = VerifierService(s.public_key())
    assert v.verify(b"m", classical) and v.verify(b"m", hybrid) and len(hybrid) > len(classical)
