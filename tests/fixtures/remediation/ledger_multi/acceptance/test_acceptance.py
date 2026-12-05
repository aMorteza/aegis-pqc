"""Hidden acceptance tests (run by `aegis qualify`, never shown to the model). Public API only (plus the staged
rollout contract: AEGIS_PQC_SIGNATURE_MODE, AEGIS_PQC_PEER_KEYS and the writer's pqc_public_key_bytes())."""
import base64, json, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from ledger.sign import EntrySigner
from ledger.verify import EntryVerifier

ML_DSA_65_SIG = 3309


def _peer_file(tmp_path, monkeypatch, *writers):
    f = tmp_path / "peers.json"
    f.write_text(json.dumps({w.public_key().hex(): w.pqc_public_key_bytes().hex() for w in writers}))
    monkeypatch.setenv("AEGIS_PQC_PEER_KEYS", str(f))


def test_chain_still_verifies_and_binds_entries():
    w = EntrySigner()
    r = EntryVerifier(w.public_key())
    chain = [w.sign_entry({"n": i, "amount": i}) for i in range(4)]
    assert r.verify_chain(chain)
    assert not r.verify_chain(chain[:2] + [dict(chain[2], amount=99)] + chain[3:])
    assert not EntryVerifier(EntrySigner().public_key()).verify_entry(chain[0])


def test_hybrid_chain_verifies_through_the_peer_key_file(tmp_path, monkeypatch):
    w, other = EntrySigner(), EntrySigner()
    _peer_file(tmp_path, monkeypatch, w, other)
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "sign-hybrid")
    chain = [w.sign_entry({"n": i, "amount": i}) for i in range(3)]
    assert len(base64.b64decode(chain[0]["sig"])) >= 64 + ML_DSA_65_SIG
    for mode in ("sign-hybrid", "hybrid-only"):
        monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", mode)
        assert EntryVerifier(w.public_key()).verify_chain(chain)
        assert not EntryVerifier(w.public_key()).verify_chain(chain[:1] + [dict(chain[1], amount=99)])
        assert not EntryVerifier(other.public_key()).verify_entry(chain[0])


def test_every_signature_byte_matters(tmp_path, monkeypatch):
    w = EntrySigner()
    _peer_file(tmp_path, monkeypatch, w)
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "sign-hybrid")
    r = EntryVerifier(w.public_key())
    e = w.sign_entry({"n": 7})
    sig = base64.b64decode(e["sig"])
    for i in sorted(set(range(0, len(sig), 59)) | {len(sig) - 1}):
        t = bytearray(sig); t[i] ^= 0x01
        assert not r.verify_entry(dict(e, sig=base64.b64encode(bytes(t)).decode())), f"flip at byte {i} accepted"


def test_classical_rejected_in_hybrid_only(tmp_path, monkeypatch):
    w = EntrySigner()
    classical = w.sign_entry({"n": 1})
    _peer_file(tmp_path, monkeypatch, w)
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "hybrid-only")
    r = EntryVerifier(w.public_key())
    assert not r.verify_entry(classical) and r.verify_entry(w.sign_entry({"n": 1}))


def test_accept_both_accepts_both_kinds(tmp_path, monkeypatch):
    w = EntrySigner()
    classical = w.sign_entry({"n": 1})
    _peer_file(tmp_path, monkeypatch, w)
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "sign-hybrid")
    hybrid = w.sign_entry({"n": 1})
    monkeypatch.setenv("AEGIS_PQC_SIGNATURE_MODE", "accept-both")
    r = EntryVerifier(w.public_key())
    assert r.verify_entry(classical) and r.verify_entry(hybrid) and len(hybrid["sig"]) > len(classical["sig"])
