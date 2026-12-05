import base64, json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import pytest
from ledger.aegis_pqc_rollout import PREFIX, RolloutConfigError
from ledger.sign import EntrySigner
from ledger.verify import EntryVerifier

MODES = ("classical", "accept-both", "sign-hybrid", "hybrid-only")


def _mode(mp, mode):
    mp.setenv("AEGIS_PQC_SIGNATURE_MODE", mode)


def _sig(e):
    return base64.b64decode(e["sig"])


def _resig(e, sig):
    return dict(e, sig=base64.b64encode(sig).decode())


def _reader(w):
    return EntryVerifier(w.public_key(), pqc_public_key=w.pqc_public_key_bytes())


def _both(mp, w, entry=None):
    entry = entry or {"n": 1}
    _mode(mp, "classical"); c = w.sign_entry(entry)
    _mode(mp, "sign-hybrid"); h = w.sign_entry(entry)
    return c, h


@pytest.mark.parametrize("mode", MODES)
def test_round_trip_across_modules_in_each_mode(monkeypatch, mode):
    _mode(monkeypatch, mode)
    w = EntrySigner()
    r = _reader(w)
    for entry in ({}, {"n": 1}, {"memo": "x" * 500}):
        e = w.sign_entry(entry)
        assert r.verify_entry(e) is True and r.verify_entry(dict(e, n=2)) is False
    assert len(w.public_key()) == 32


def test_signature_kind_per_mode(monkeypatch):
    w = EntrySigner()
    for mode, hybrid in (("classical", False), ("accept-both", False), ("sign-hybrid", True), ("hybrid-only", True)):
        _mode(monkeypatch, mode)
        sig = _sig(w.sign_entry({"n": 1}))
        assert sig.startswith(PREFIX) is hybrid and (len(sig) == 64) is (not hybrid)


@pytest.mark.parametrize("mode", ("accept-both", "sign-hybrid"))
def test_accepts_both_kinds(monkeypatch, mode):
    w = EntrySigner()
    c, h = _both(monkeypatch, w)
    _mode(monkeypatch, mode)
    r = _reader(w)
    assert r.verify_entry(c) is True and r.verify_entry(h) is True


def test_classical_only_and_wrong_header_rejected_in_hybrid_only(monkeypatch):
    w = EntrySigner()
    c, h = _both(monkeypatch, w)
    _mode(monkeypatch, "hybrid-only")
    r = _reader(w)
    assert r.verify_entry(c) is False and r.verify_entry(h) is True
    assert r.verify_entry(_resig(h, b"Y" * len(PREFIX) + _sig(h)[len(PREFIX):])) is False


def test_classical_mode_rejects_hybrid(monkeypatch):
    w = EntrySigner()
    c, h = _both(monkeypatch, w)
    _mode(monkeypatch, "classical")
    r = _reader(w)
    assert r.verify_entry(h) is False and r.verify_entry(c) is True


@pytest.mark.parametrize("mode", ("accept-both", "sign-hybrid", "hybrid-only"))
def test_tamper_in_either_half_rejected(monkeypatch, mode):
    w = EntrySigner()
    _, h = _both(monkeypatch, w)
    _mode(monkeypatch, mode)
    r = _reader(w)
    sig = _sig(h)
    for i in (len(PREFIX) + 7, len(sig) - 1):
        t = bytearray(sig); t[i] ^= 1
        assert r.verify_entry(_resig(h, bytes(t))) is False
    assert r.verify_entry(h) is True


def test_classical_tamper_and_garbage_rejected(monkeypatch):
    w = EntrySigner()
    c, _ = _both(monkeypatch, w)
    t = bytearray(_sig(c)); t[-1] ^= 1
    for mode in ("classical", "accept-both", "sign-hybrid"):
        _mode(monkeypatch, mode)
        r = _reader(w)
        assert r.verify_entry(_resig(c, bytes(t))) is False
        assert r.verify_entry({"n": 1}) is False and r.verify_entry(dict(c, sig="!!")) is False


def test_foreign_writer_rejected(monkeypatch):
    w, other = EntrySigner(), EntrySigner()
    _, h = _both(monkeypatch, other)
    _mode(monkeypatch, "accept-both")
    assert _reader(w).verify_entry(h) is False
    assert EntryVerifier(w.public_key(), pqc_public_key=other.pqc_public_key_bytes()).verify_entry(h) is False


def test_peer_file_supplies_the_writer_key(monkeypatch, tmp_path):
    w = EntrySigner()
    _, h = _both(monkeypatch, w)
    f = tmp_path / "peers.json"
    f.write_text(json.dumps({w.public_key().hex(): w.pqc_public_key_bytes().hex()}))
    monkeypatch.setenv("AEGIS_PQC_PEER_KEYS", str(f))
    r = EntryVerifier(w.public_key())
    for mode in ("accept-both", "sign-hybrid", "hybrid-only"):
        _mode(monkeypatch, mode)
        assert r.verify_entry(h) is True
    other = EntrySigner()
    assert EntryVerifier(w.public_key(), pqc_public_key=other.pqc_public_key_bytes()).verify_entry(h) is False


def test_missing_writer_key(monkeypatch):
    w = EntrySigner()
    c, h = _both(monkeypatch, w)
    r = EntryVerifier(w.public_key())
    _mode(monkeypatch, "accept-both")
    assert r.verify_entry(h) is False and r.verify_entry(c) is True
    for mode in ("sign-hybrid", "hybrid-only"):
        _mode(monkeypatch, mode)
        with pytest.raises(RolloutConfigError):
            r.verify_entry(h)


def test_invalid_mode_fails_closed(monkeypatch):
    w = EntrySigner()
    e = w.sign_entry({"n": 1})
    _mode(monkeypatch, "bogus")
    with pytest.raises(ValueError):
        w.sign_entry({"n": 1})
    with pytest.raises(ValueError):
        EntryVerifier(w.public_key()).verify_entry(e)
