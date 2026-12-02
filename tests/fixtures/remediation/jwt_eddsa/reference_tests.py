import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
from tokens.jwt import ALG, InvalidToken, JwtIssuer, _b64, _unb64


def test_equivalence_hybrid_alg(tmp_path):
    iss = JwtIssuer(str(tmp_path))
    tok = iss.issue({"sub": "svc"})
    assert json.loads(_unb64(tok.split(".")[0]))["alg"] == ALG == "EdDSA+ML-DSA-65"
    assert iss.verify(tok)["sub"] == "svc"


def test_tamper_in_either_half_rejected(tmp_path):
    iss = JwtIssuer(str(tmp_path))
    h, b, s = iss.issue({"sub": "svc"}).split(".")
    sig = _unb64(s)
    for i in (3, len(sig) - 1):
        t = bytearray(sig); t[i] ^= 1
        with pytest.raises(InvalidToken):
            iss.verify(h + "." + b + "." + _b64(bytes(t)))


def test_classical_eddsa_token_rejected(tmp_path):
    iss = JwtIssuer(str(tmp_path))
    h, b, _ = iss.issue({"sub": "svc"}).split(".")
    ed = iss._sk
    for hdr in (h, _b64(json.dumps({"alg": "EdDSA", "typ": "JWT"}).encode())):
        with pytest.raises(InvalidToken):
            iss.verify(hdr + "." + b + "." + _b64(ed.sign((hdr + "." + b).encode())))
