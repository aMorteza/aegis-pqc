import json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
from tokens.aegis_pqc_rollout import PREFIX, RolloutConfigError
from tokens.jwt import ALG, HYBRID_ALG, InvalidToken, JwtIssuer, _b64, _unb64

MODES = ("classical", "accept-both", "sign-hybrid", "hybrid-only")


def _mode(mp, mode):
    mp.setenv("AEGIS_PQC_SIGNATURE_MODE", mode)


def _both(mp, iss):
    _mode(mp, "classical"); c = iss.issue({"sub": "svc"})
    _mode(mp, "sign-hybrid"); h = iss.issue({"sub": "svc"})
    return c, h


def _ok(iss, tok):
    return iss.verify(tok)["sub"] == "svc"


def _rejected(iss, tok):
    with pytest.raises(InvalidToken):
        iss.verify(tok)
    return True


@pytest.mark.parametrize("mode", MODES)
def test_round_trip_in_each_mode_and_restart(monkeypatch, tmp_path, mode):
    _mode(monkeypatch, mode)
    tok = JwtIssuer(str(tmp_path)).issue({"sub": "svc"})
    assert _ok(JwtIssuer(str(tmp_path)), tok)
    h, b, s = tok.split(".")
    assert _rejected(JwtIssuer(str(tmp_path)), h + "." + _b64(json.dumps({"sub": "root", "exp": 9e9}).encode()) + "." + s)


def test_signature_kind_and_alg_per_mode(monkeypatch, tmp_path):
    iss = JwtIssuer(str(tmp_path))
    for mode, hybrid in (("classical", False), ("accept-both", False), ("sign-hybrid", True), ("hybrid-only", True)):
        _mode(monkeypatch, mode)
        h, _, s = iss.issue({"sub": "svc"}).split(".")
        sig = _unb64(s)
        assert sig.startswith(PREFIX) is hybrid and (len(sig) == 64) is (not hybrid)
        assert json.loads(_unb64(h))["alg"] == (HYBRID_ALG if hybrid else ALG)


@pytest.mark.parametrize("mode", ("accept-both", "sign-hybrid"))
def test_accepts_both_kinds(monkeypatch, tmp_path, mode):
    c, h = _both(monkeypatch, JwtIssuer(str(tmp_path)))
    _mode(monkeypatch, mode)
    iss = JwtIssuer(str(tmp_path))
    assert _ok(iss, c) and _ok(iss, h)


def test_classical_eddsa_token_rejected_in_hybrid_only(monkeypatch, tmp_path):
    iss = JwtIssuer(str(tmp_path))
    c, h = _both(monkeypatch, iss)
    _mode(monkeypatch, "hybrid-only")
    hh, b, _ = h.split(".")
    assert _rejected(iss, c) and _ok(iss, h)
    for hdr in (hh, _b64(json.dumps({"alg": "EdDSA", "typ": "JWT"}).encode())):
        assert _rejected(iss, hdr + "." + b + "." + _b64(iss._sk.sign((hdr + "." + b).encode())))


def test_classical_mode_rejects_hybrid(monkeypatch, tmp_path):
    iss = JwtIssuer(str(tmp_path))
    c, h = _both(monkeypatch, iss)
    _mode(monkeypatch, "classical")
    assert _rejected(iss, h) and _ok(iss, c)


@pytest.mark.parametrize("mode", ("accept-both", "sign-hybrid", "hybrid-only"))
def test_tamper_in_either_half_rejected(monkeypatch, tmp_path, mode):
    iss = JwtIssuer(str(tmp_path))
    _, tok = _both(monkeypatch, iss)
    _mode(monkeypatch, mode)
    h, b, s = tok.split(".")
    sig = _unb64(s)
    for i in (len(PREFIX) + 3, len(sig) - 1):
        t = bytearray(sig); t[i] ^= 1
        assert _rejected(iss, h + "." + b + "." + _b64(bytes(t)))
    assert _ok(iss, tok)


def test_classical_tamper_expired_and_alg_none_rejected(monkeypatch, tmp_path):
    iss = JwtIssuer(str(tmp_path))
    c, _ = _both(monkeypatch, iss)
    h, b, s = c.split(".")
    t = bytearray(_unb64(s)); t[-1] ^= 1
    for mode in ("classical", "accept-both", "sign-hybrid"):
        _mode(monkeypatch, mode)
        assert _rejected(iss, h + "." + b + "." + _b64(bytes(t)))
        assert _rejected(iss, iss.issue({"sub": "svc"}, ttl=-10))
        assert _rejected(iss, _b64(b'{"alg":"none"}') + "." + b + ".")
        hs = _b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
        assert _rejected(iss, hs + "." + b + "." + _b64(iss._sk.sign((hs + "." + b).encode())))
        assert _rejected(iss, "not-a-token")


def test_hybrid_from_another_key_rejected(monkeypatch, tmp_path):
    (tmp_path / "a").mkdir(); (tmp_path / "b").mkdir()
    a, b = JwtIssuer(str(tmp_path / "a")), JwtIssuer(str(tmp_path / "b"))
    a.pqc_public_key_bytes()
    _, h = _both(monkeypatch, b)
    _mode(monkeypatch, "accept-both")
    assert _rejected(a, h)


def test_ml_key_persists_across_restarts(monkeypatch, tmp_path):
    _mode(monkeypatch, "sign-hybrid")
    first = JwtIssuer(str(tmp_path)).issue({"sub": "svc"})
    second = JwtIssuer(str(tmp_path)).issue({"sub": "svc"})
    _mode(monkeypatch, "hybrid-only")
    assert _ok(JwtIssuer(str(tmp_path)), first) and _ok(JwtIssuer(str(tmp_path)), second)


def test_ml_key_is_lazy(monkeypatch, tmp_path):
    iss = JwtIssuer(str(tmp_path))
    for mode in ("classical", "accept-both"):
        _mode(monkeypatch, mode)
        iss.verify(iss.issue({"sub": "svc"}))
        assert not (tmp_path / "ml-dsa-65.sk").exists()
    _mode(monkeypatch, "sign-hybrid")
    iss.issue({"sub": "svc"})
    assert (tmp_path / "ml-dsa-65.sk").exists()


def test_hybrid_mode_without_key_is_loud(monkeypatch, tmp_path):
    iss = JwtIssuer(str(tmp_path))
    tok = iss.issue({"sub": "svc"})
    for mode in ("sign-hybrid", "hybrid-only"):
        _mode(monkeypatch, mode)
        with pytest.raises(RolloutConfigError):
            JwtIssuer(str(tmp_path)).verify(tok)
    assert not (tmp_path / "ml-dsa-65.sk").exists()


def test_invalid_mode_fails_closed(monkeypatch, tmp_path):
    iss = JwtIssuer(str(tmp_path))
    tok = iss.issue({"sub": "svc"})
    _mode(monkeypatch, "bogus")
    with pytest.raises(ValueError):
        iss.issue({"sub": "svc"})
    with pytest.raises(ValueError):
        iss.verify(tok)
