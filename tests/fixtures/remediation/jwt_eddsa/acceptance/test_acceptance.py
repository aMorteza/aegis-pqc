"""Hidden acceptance tests (run by `aegis qualify`, never shown to the model). Public API, the JWT wire format
and the existing on-disk Ed25519 key only."""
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


def test_behaviour_preserved_and_survives_restart(tmp_path):
    _existing(tmp_path)
    tok = JwtIssuer(str(tmp_path)).issue({"sub": "svc", "scope": ["a"]})
    claims = JwtIssuer(str(tmp_path)).verify(tok)
    assert claims["sub"] == "svc" and claims["scope"] == ["a"] and claims["exp"] > time.time()
    with pytest.raises(InvalidToken):
        JwtIssuer(str(tmp_path)).verify(JwtIssuer(str(tmp_path)).issue({"sub": "svc"}, ttl=-5))


def test_existing_key_file_untouched_and_signature_is_hybrid(tmp_path):
    key = _existing(tmp_path)
    tok = JwtIssuer(str(tmp_path)).issue({"sub": "svc"})
    assert (tmp_path / "ed25519.key").read_bytes() == key.private_bytes_raw()
    assert len(unb64(tok.split(".")[2])) >= 64 + ML_DSA_65_SIG


def test_tokens_signed_only_by_the_ed25519_key_rejected(tmp_path):
    key = _existing(tmp_path)
    iss = JwtIssuer(str(tmp_path))
    h, b, _ = iss.issue({"sub": "svc"}).split(".")
    for hdr in (h, b64(json.dumps({"alg": "EdDSA", "typ": "JWT"}).encode())):
        forged = hdr + "." + b + "." + b64(key.sign((hdr + "." + b).encode()))
        with pytest.raises(InvalidToken):
            iss.verify(forged)


def test_every_signature_byte_matters(tmp_path):
    iss = JwtIssuer(str(tmp_path))
    h, b, s = iss.issue({"sub": "svc"}).split(".")
    sig = unb64(s)
    for i in sorted(set(range(0, len(sig), 57)) | {len(sig) - 1}):
        t = bytearray(sig); t[i] ^= 0x01
        with pytest.raises(InvalidToken):
            iss.verify(h + "." + b + "." + b64(bytes(t)))
