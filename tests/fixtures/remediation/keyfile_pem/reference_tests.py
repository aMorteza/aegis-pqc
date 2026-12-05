import os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
from cryptography.hazmat.primitives import serialization
from release.aegis_pqc_rollout import PREFIX, RolloutConfigError
from release.signer import ReleaseSigner

MODES = ("classical", "accept-both", "sign-hybrid", "hybrid-only")


def _mode(mp, mode):
    mp.setenv("AEGIS_PQC_SIGNATURE_MODE", mode)


def _both(mp, s, data=b"d"):
    _mode(mp, "classical"); c = s.sign_artifact(data)
    _mode(mp, "sign-hybrid"); h = s.sign_artifact(data)
    return c, h


@pytest.mark.parametrize("mode", MODES)
def test_round_trip_in_each_mode(monkeypatch, tmp_path, mode):
    _mode(monkeypatch, mode)
    s = ReleaseSigner(str(tmp_path / "k.pem"))
    for data in (b"", b"a", os.urandom(4096)):
        sig = s.sign_artifact(data)
        assert s.verify_artifact(data, sig) is True and s.verify_artifact(data + b"x", sig) is False


def test_signature_kind_per_mode(monkeypatch, tmp_path):
    s = ReleaseSigner(str(tmp_path / "k.pem"))
    for mode, hybrid in (("classical", False), ("accept-both", False), ("sign-hybrid", True), ("hybrid-only", True)):
        _mode(monkeypatch, mode)
        sig = s.sign_artifact(b"d")
        assert sig.startswith(PREFIX) is hybrid and (len(sig) == 64) is (not hybrid)


@pytest.mark.parametrize("mode", ("accept-both", "sign-hybrid"))
def test_accepts_both_kinds_across_restart(monkeypatch, tmp_path, mode):
    path = str(tmp_path / "k.pem")
    c, h = _both(monkeypatch, ReleaseSigner(path))
    _mode(monkeypatch, mode)
    s = ReleaseSigner(path)
    assert s.verify_artifact(b"d", c) is True and s.verify_artifact(b"d", h) is True


def test_classical_only_rejected_in_hybrid_only(monkeypatch, tmp_path):
    path = str(tmp_path / "k.pem")
    s = ReleaseSigner(path)
    c, h = _both(monkeypatch, s)
    with open(path, "rb") as f:
        ed = serialization.load_pem_private_key(f.read(), password=None)
    _mode(monkeypatch, "hybrid-only")
    b = ReleaseSigner(path)
    assert b.verify_artifact(b"d", c) is False and b.verify_artifact(b"d", ed.sign(b"d")) is False
    assert b.verify_artifact(b"d", h) is True
    assert b.verify_artifact(b"d", b"Z" * len(PREFIX) + h[len(PREFIX):]) is False


def test_classical_mode_rejects_hybrid(monkeypatch, tmp_path):
    s = ReleaseSigner(str(tmp_path / "k.pem"))
    c, h = _both(monkeypatch, s)
    _mode(monkeypatch, "classical")
    assert s.verify_artifact(b"d", h) is False and s.verify_artifact(b"d", c) is True


@pytest.mark.parametrize("mode", ("accept-both", "sign-hybrid", "hybrid-only"))
def test_tamper_in_either_half_rejected(monkeypatch, tmp_path, mode):
    s = ReleaseSigner(str(tmp_path / "k.pem"))
    _, h = _both(monkeypatch, s)
    _mode(monkeypatch, mode)
    for i in (len(PREFIX) + 3, len(h) - 1):
        t = bytearray(h); t[i] ^= 1
        assert s.verify_artifact(b"d", bytes(t)) is False
    assert s.verify_artifact(b"d", h) is True


def test_classical_tamper_rejected(monkeypatch, tmp_path):
    s = ReleaseSigner(str(tmp_path / "k.pem"))
    c, _ = _both(monkeypatch, s)
    t = bytearray(c); t[-1] ^= 1
    for mode in ("classical", "accept-both", "sign-hybrid"):
        _mode(monkeypatch, mode)
        assert s.verify_artifact(b"d", bytes(t)) is False


def test_hybrid_from_another_key_rejected(monkeypatch, tmp_path):
    a, b = ReleaseSigner(str(tmp_path / "a.pem")), ReleaseSigner(str(tmp_path / "b.pem"))
    a.pqc_public_key_bytes()
    _, h = _both(monkeypatch, b)
    _mode(monkeypatch, "accept-both")
    assert a.verify_artifact(b"d", h) is False


def test_ml_key_is_lazy_and_persisted(monkeypatch, tmp_path):
    path = str(tmp_path / "k.pem")
    for mode in ("classical", "accept-both"):
        _mode(monkeypatch, mode)
        s = ReleaseSigner(path)
        s.verify_artifact(b"d", s.sign_artifact(b"d"))
        assert not os.path.exists(path + ".ml-dsa-65")
    _mode(monkeypatch, "sign-hybrid")
    h = ReleaseSigner(path).sign_artifact(b"d")
    assert oct(os.stat(path + ".ml-dsa-65").st_mode & 0o777) == "0o600"
    assert ReleaseSigner(path).verify_artifact(b"d", h) is True
    assert ReleaseSigner(path).pqc_public_key_bytes() == ReleaseSigner(path).pqc_public_key_bytes()


def test_hybrid_mode_without_key_is_loud(monkeypatch, tmp_path):
    for mode in ("sign-hybrid", "hybrid-only"):
        _mode(monkeypatch, mode)
        with pytest.raises(RolloutConfigError):
            ReleaseSigner(str(tmp_path / "k.pem")).verify_artifact(b"d", b"x" * 64)
    assert not os.path.exists(str(tmp_path / "k.pem.ml-dsa-65"))


def test_invalid_mode_fails_closed(monkeypatch, tmp_path):
    s = ReleaseSigner(str(tmp_path / "k.pem"))
    _mode(monkeypatch, "bogus")
    with pytest.raises(ValueError):
        s.sign_artifact(b"d")
    with pytest.raises(ValueError):
        s.verify_artifact(b"d", b"x" * 64)
