"""Hidden acceptance tests (run by `aegis qualify`, never shown to the model). Public API, the JWT wire format
and the existing on-disk Ed25519 key only (plus the staged rollout setting AEGIS_PQC_SIGNATURE_MODE)."""
import base64, json, os, sys, time
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from tokens.jwt import InvalidToken, JwtIssuer

ML_DSA_65_SIG = 3309


def b64(d):
    return base64.urlsafe_b64encode(d).rstrip(b"=").decode()


def unb64(t):
    return base64.urlsafe_b64decode(t + "=" * (-len(t) % 4))


def _existing(tmp_path):
    key = Ed25519PrivateKey.generate()
    (tmp_path / "ed25519.key").write_bytes(key.private_bytes_raw())
    return key


@pytest.mark.parametrize("mode", (None, "sign-hybrid"))
def test_behaviour_preserved_and_survives_restart(tmp_path, monkeypatch, mode):
    if mode:
        monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", mode)
    _existing(tmp_path)
    tok = JwtIssuer(str(tmp_path)).issue({"sub": "svc", "scope": ["a"]})
    claims = JwtIssuer(str(tmp_path)).verify(tok)
    assert claims["sub"] == "svc" and claims["scope"] == ["a"] and claims["exp"] > time.time()
    with pytest.raises(InvalidToken):
        JwtIssuer(str(tmp_path)).verify(JwtIssuer(str(tmp_path)).issue({"sub": "svc"}, ttl=-5))


def test_existing_key_file_untouched_and_signature_is_hybrid_in_sign_hybrid(tmp_path, monkeypatch):
    key = _existing(tmp_path)
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "sign-hybrid")
    tok = JwtIssuer(str(tmp_path)).issue({"sub": "svc"})
    assert (tmp_path / "ed25519.key").read_bytes() == key.private_bytes_raw()
    assert len(unb64(tok.split(".")[2])) >= 64 + ML_DSA_65_SIG


def test_tokens_signed_only_by_the_ed25519_key_rejected_in_hybrid_only(tmp_path, monkeypatch):
    key = _existing(tmp_path)
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "sign-hybrid")
    iss = JwtIssuer(str(tmp_path))
    h, b, _ = iss.issue({"sub": "svc"}).split(".")
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "hybrid-only")
    for hdr in (h, b64(json.dumps({"alg": "EdDSA", "typ": "JWT"}).encode())):
        forged = hdr + "." + b + "." + b64(key.sign((hdr + "." + b).encode()))
        with pytest.raises(InvalidToken):
            iss.verify(forged)


def test_every_signature_byte_matters(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "sign-hybrid")
    iss = JwtIssuer(str(tmp_path))
    h, b, s = iss.issue({"sub": "svc"}).split(".")
    sig = unb64(s)
    for i in sorted(set(range(0, len(sig), 57)) | {len(sig) - 1}):
        t = bytearray(sig); t[i] ^= 0x01
        with pytest.raises(InvalidToken):
            iss.verify(h + "." + b + "." + b64(bytes(t)))


def test_accept_both_accepts_both_kinds(tmp_path, monkeypatch):
    key = _existing(tmp_path)
    classical = JwtIssuer(str(tmp_path)).issue({"sub": "svc"})
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "sign-hybrid")
    hybrid = JwtIssuer(str(tmp_path)).issue({"sub": "svc"})
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "accept-both")
    iss = JwtIssuer(str(tmp_path))
    assert iss.verify(classical)["sub"] == "svc" and iss.verify(hybrid)["sub"] == "svc"
    assert len(unb64(hybrid.split(".")[2])) > len(unb64(classical.split(".")[2]))
    assert (tmp_path / "ed25519.key").read_bytes() == key.private_bytes_raw()


def _legacy_eddsa_reader_accepts(token, public_key):
    """What an unpatched reader does: alg must be "EdDSA" and the Ed25519 signature must cover the signing input."""
    h, b, s = token.split(".")
    if json.loads(unb64(h)).get("alg") != "EdDSA":
        return False
    try:
        public_key.verify(unb64(s), (h + "." + b).encode())
        return True
    except Exception:
        return False


@pytest.mark.parametrize("mode", (None, "classical", "accept-both"))
def test_unpatched_readers_still_accept_tokens_before_sign_hybrid(tmp_path, monkeypatch, mode):
    if mode:
        monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", mode)
    key = _existing(tmp_path)
    tok = JwtIssuer(str(tmp_path)).issue({"sub": "svc"})
    assert _legacy_eddsa_reader_accepts(tok, key.public_key())
    assert not _legacy_eddsa_reader_accepts(tok, Ed25519PrivateKey.generate().public_key())
