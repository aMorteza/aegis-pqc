import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
from tokens.jwt import InvalidToken, JwtIssuer, _b64


def test_roundtrip(tmp_path):
    iss = JwtIssuer(str(tmp_path))
    assert iss.verify(iss.issue({"sub": "svc-a"}))["sub"] == "svc-a"


def test_restart_keeps_tokens_valid(tmp_path):
    tok = JwtIssuer(str(tmp_path)).issue({"sub": "svc-a"})
    assert JwtIssuer(str(tmp_path)).verify(tok)["sub"] == "svc-a"


def test_rejects_tampered_expired_and_alg_none(tmp_path):
    iss = JwtIssuer(str(tmp_path))
    h, b, s = iss.issue({"sub": "svc-a"}).split(".")
    with pytest.raises(InvalidToken):
        iss.verify(h + "." + _b64(json.dumps({"sub": "root", "exp": 9e9}).encode()) + "." + s)
    with pytest.raises(InvalidToken):
        iss.verify(iss.issue({"sub": "svc-a"}, ttl=-10))
    with pytest.raises(InvalidToken):
        iss.verify(_b64(b'{"alg":"none"}') + "." + b + ".")
    with pytest.raises(InvalidToken):
        iss.verify("not-a-token")
