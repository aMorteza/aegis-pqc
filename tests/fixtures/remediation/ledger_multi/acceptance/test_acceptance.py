"""Hidden acceptance tests (run by `aegis qualify`, never shown to the model). Public API only."""
import base64, os, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from ledger.sign import EntrySigner
from ledger.verify import EntryVerifier

ML_DSA_65_PK, ML_DSA_65_SIG = 1952, 3309


def test_chain_still_verifies_and_binds_entries():
    w = EntrySigner()
    r = EntryVerifier(w.public_key())
    chain = [w.sign_entry({"n": i, "amount": i}) for i in range(4)]
    assert r.verify_chain(chain)
    assert not r.verify_chain(chain[:2] + [dict(chain[2], amount=99)] + chain[3:])
    assert not EntryVerifier(EntrySigner().public_key()).verify_entry(chain[0])


def test_public_key_and_signature_carry_ml_dsa_65():
    w = EntrySigner()
    assert len(w.public_key()) >= 32 + ML_DSA_65_PK
    assert len(base64.b64decode(w.sign_entry({"n": 1})["sig"])) >= 64 + ML_DSA_65_SIG


def test_every_signature_byte_matters():
    w = EntrySigner()
    r = EntryVerifier(w.public_key())
    e = w.sign_entry({"n": 7})
    sig = base64.b64decode(e["sig"])
    for i in sorted(set(range(0, len(sig), 59)) | {len(sig) - 1}):
        t = bytearray(sig); t[i] ^= 0x01
        assert not r.verify_entry(dict(e, sig=base64.b64encode(bytes(t)).decode())), f"flip at byte {i} accepted"
