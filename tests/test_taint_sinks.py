"""Layer 2 taint analysis: crypto outputs into equality, map-key, hash and size/structural sinks."""
import json
import os
import textwrap

import pytest

from aegis import taint_sinks as ts
from aegis.size_budget import HYBRID_BYTES, b64_len

SIG = HYBRID_BYTES["ED25519"]["signature"]          # 3373
CT = HYBRID_BYTES["ECDH_X25519"]["ciphertext"]      # 1120

PQ_SIGN = "    from pqcrypto.sign import ml_dsa_65\n"   # indented to match the dedented bodies
PQ_KEM = "    from pqcrypto.kem import ml_kem_768\n"
ED = "    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey\n"


def scan(src, caps=None):
    return ts.scan_source(textwrap.dedent(src), "m.py", caps)


def sinks(src, caps=None):
    return [(f.sink_kind, f.sink, f.artifact) for f in scan(src, caps).findings]


# --------------------------------------------------------------------------------------- clean call sites
CLEAN = [
    PQ_SIGN + """
    def run(msg):
        pk, sk = ml_dsa_65.keygen()
        sig = ml_dsa_65.sign(sk, msg)
        ml_dsa_65.verify(pk, msg, sig)
        return True
    """,
    PQ_KEM + """
    import hashlib
    def run():
        pk, sk = ml_kem_768.keygen()
        ct, ss = ml_kem_768.encaps(pk)
        assert ml_kem_768.decaps(sk, ct) == ss         # shared secret: not a source
        return hashlib.sha256(ss).digest()             # KDF-style use of the shared secret
    """,
    PQ_SIGN + """
    def check(msg):
        pk, sk = ml_dsa_65.keygen()
        sig = ml_dsa_65.sign(sk, msg)
        if sig is None:
            raise ValueError
        if len(sig) != ml_dsa_65.SIGNATURE_SIZE:       # symbolic size, not a pinned constant
            raise ValueError
        return sk == sk                                # secret key from keygen is not tainted
    """,
    PQ_KEM + """
    import hashlib
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.kdf.hkdf import HKDF
    def derive(ss):
        pk, sk = ml_kem_768.keygen()
        ct, _ = ml_kem_768.encaps(pk)
        info = b"ctx" + hashlib.sha256(pk + ct).digest()   # transcript binding into HKDF info
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=info).derive(ss)
    """,
]


@pytest.mark.parametrize("src", CLEAN)
def test_clean_call_sites(src):
    assert scan(src).findings == []


def test_kdf_transcript_hash_is_sanctioned_not_a_finding():
    r = scan(CLEAN[3])
    assert r.findings == [] and [s["use"] for s in r.sanctioned] == ["kdf_transcript"]


def test_send_under_cap_goes_to_constraints_ok():
    r = scan(PQ_KEM + """
    import socket
    def hello(sock):
        pk, sk = ml_kem_768.keygen()
        sock.sendto(pk, ("10.0.0.2", 9))
    """, caps={"datagram": 1472})
    assert r.findings == [] and [c.sink for c in r.constraints_ok] == ["datagram .sendto()"]


# --------------------------------------------------------------------------------------- equality sinks
def test_signature_equality():
    assert ("equality", "==", "signature") in sinks(PQ_SIGN + """
    def idempotent(sk, msg, stored):
        return ml_dsa_65.sign(sk, msg) == stored
    """)


def test_compare_digest_is_still_equality():
    assert ("equality", "compare_digest", "signature") in sinks(PQ_SIGN + """
    import hmac
    def same(sk, msg, stored):
        sig = ml_dsa_65.sign(sk, msg)
        return hmac.compare_digest(sig, stored)
    """)


def test_ciphertext_inequality_and_membership():
    got = sinks(PQ_KEM + """
    def replay(pk, seen):
        ct, ss = ml_kem_768.encaps(pk)
        if ct in seen:
            return True
        return ct != b""
    """)
    assert ("map_key", "in", "ciphertext") in got and ("equality", "!=", "ciphertext") in got


# --------------------------------------------------------------------------------------- map-key sinks
def test_dict_store_and_literal_key_and_set():
    got = sinks(PQ_SIGN + """
    CACHE = {}
    def remember(sk, msg):
        sig = ml_dsa_65.sign(sk, msg)
        CACHE[sig] = msg
        seen = {sig}
        return {sig: 1}, CACHE.get(sig), seen
    """)
    for s in ("[key]", "{key: ...}", "{element}", ".get()"):
        assert ("map_key", s, "signature") in got


def test_public_key_as_identity_key():
    assert ("map_key", ".setdefault()", "public_key") in sinks(PQ_SIGN + """
    def enroll(registry, user):
        pk, _ = ml_dsa_65.keygen()
        registry.setdefault(pk, user)
    """)


# --------------------------------------------------------------------------------------- hash sinks
def test_hash_sinks():
    got = sinks(PQ_SIGN + PQ_KEM + """
    import hashlib
    from hashlib import blake2b
    def ids(sk, msg, pk2):
        sig = ml_dsa_65.sign(sk, msg)
        ct, _ = ml_kem_768.encaps(pk2)
        h = hashlib.sha256()
        h.update(sig)
        return hashlib.sha256(sig).hexdigest(), blake2b(ct).digest(), hash(sig), hashlib.new("sha3_256", ct)
    """)
    assert ("hash", "hashlib.sha256", "signature") in got
    assert ("hash", "blake2b", "ciphertext") in got
    assert ("hash", ".update()", "signature") in got
    assert ("hash", "hash()", "signature") in got
    assert ("hash", "hashlib.new", "ciphertext") in got


def test_public_key_fingerprint_is_reported():
    assert ("hash", "hashlib.sha256", "public_key") in sinks(PQ_SIGN + """
    import hashlib
    def key_id():
        pk, _ = ml_dsa_65.keygen()
        return hashlib.sha256(pk).hexdigest()[:16]
    """)


# --------------------------------------------------------------------------------------- size / structural sinks
def test_struct_fixed_width():
    r = scan(PQ_SIGN + """
    import struct
    FRAME = struct.Struct("!Q64s")
    def frame(sk, seq, msg):
        sig = ml_dsa_65.sign(sk, msg)
        a = struct.pack("!H64s", 1, sig)
        b = FRAME.pack(seq, sig)
        return a, b
    """)
    got = [(f.sink, f.needed, f.cap, f.unit) for f in r.findings]
    assert got.count(("struct '64s'", SIG, 64, "bytes")) == 2


def test_slice_write_truncation_ctypes_and_len_pin():
    got = sinks(PQ_SIGN + """
    import ctypes
    def pack(sk, msg):
        sig = ml_dsa_65.sign(sk, msg)
        buf = bytearray(128)
        buf[0:64] = sig
        head = sig[:64]
        arr = (ctypes.c_char * 64).from_buffer_copy(sig)
        assert len(sig) == 64
        return buf, head, arr
    """)
    for s in ("buffer[0:64]", "truncation [:64]", "ctypes array[64]", "len() == N"):
        assert ("size", s, "signature") in got


def test_len_pinned_to_hybrid_size_is_ok():
    r = scan(PQ_SIGN + f"""
    def ok(sk, msg):
        sig = ml_dsa_65.sign(sk, msg)
        assert len(sig) == {SIG}
    """)
    assert r.findings == [] and r.constraints_ok[0].sink == "len() == N"


def test_orm_column_declared_in_module():
    r = scan(PQ_SIGN + """
    from sqlalchemy import Column, String
    class Receipt(Base):
        signature = Column(String(128))
    def store(sk, msg):
        r = Receipt(signature=ml_dsa_65.sign(sk, msg).hex())
        return r
    """)
    f = r.findings[0]
    assert (f.sink, f.cap, f.unit, f.needed, f.encoding) == ("column signature", 128, "chars", 2 * SIG, "hex")


def test_transport_caps_only_when_configured():
    src = PQ_SIGN + """
    import base64
    def respond(resp, sk, body, sock):
        sig = ml_dsa_65.sign(sk, body)
        resp.set_cookie("s", base64.b64encode(sig).decode())
        resp.headers["X-Signature"] = sig.hex()
        sock.sendto(body + sig, ("h", 1))
    """
    assert scan(src).findings == []                         # no caps: transport not checked
    r = scan(src, caps={"cookie": 4096, "header": 4096, "datagram": 1472})
    got = {f.sink: (f.needed, f.cap) for f in r.findings}
    assert got["cookie"] == (b64_len(SIG), 4096)
    assert got["header"] == (2 * SIG, 4096)                 # hex: 6,746 chars
    assert got["datagram .sendto()"] == (SIG, 1472)


def test_ciphertext_size_uses_kem_table():
    r = scan(PQ_KEM + """
    import struct
    def wire(pk):
        ct, ss = ml_kem_768.encaps(pk)
        return struct.pack("!1024s", ct)
    """)
    assert (r.findings[0].artifact, r.findings[0].needed, r.findings[0].cap) == ("ciphertext", CT, 1024)


# --------------------------------------------------------------------------------------- precision / propagation
def test_keygen_secret_key_not_tainted():
    assert sinks(PQ_SIGN + """
    CACHE = {}
    def f():
        pk, sk = ml_dsa_65.keygen()
        CACHE[sk] = 1
        kp = ml_dsa_65.keygen()
        CACHE[kp[1]] = 2
    """) == []


def test_unknown_tuple_positions_are_not_smeared():
    assert sinks(ED + """
    def f(wrapper, msg, signer):
        got_fp, sig_b64 = wrapper.sign(msg)       # wrapper returns (fingerprint, signature)
        return got_fp != signer
    """) == []


def test_helper_return_and_parameter_propagation():
    got = sinks(PQ_SIGN + """
    CACHE = {}
    def make(sk, msg):
        return ml_dsa_65.sign(sk, msg)
    def remember(token):
        CACHE[token] = True
    def flow(sk, msg):
        remember(make(sk, msg))
    """)
    assert got == [("map_key", "[key]", "signature")]


def test_self_attribute_across_methods():
    assert ("equality", "==", "public_key") in sinks(PQ_SIGN + """
    class Node:
        def __init__(self):
            self.pk, self._sk = ml_dsa_65.keygen()
        def is_me(self, other):
            return self.pk == other
    """)


def test_hybrid_concatenation_and_origins():
    r = scan(PQ_SIGN + ED + """
    def hybrid(sk_pq, msg):
        ed = Ed25519PrivateKey.generate()
        combo = ed.sign(msg) + ml_dsa_65.sign(sk_pq, msg)
        classical_only = ed.sign(msg)
        a = combo == b""
        b = classical_only == b""
        return a, b
    """)
    assert [(f.artifact, f.origin) for f in r.findings] == [("signature", "hybrid"), ("signature", "classical")]


def test_object_api_and_oqs():
    got = sinks(PQ_KEM + """
    import oqs
    def a(pkb, seen):
        ct, ss = ml_kem_768.PublicKey(pkb).encaps()
        return ct in seen
    def b(msg, seen):
        with oqs.Signature("ML-DSA-65") as s:
            pk = s.generate_keypair()
            sig = s.sign(msg)
        return {pk: sig}, sig == b""
    """)
    assert ("map_key", "in", "ciphertext") in got
    assert ("map_key", "{key: ...}", "public_key") in got
    assert ("equality", "==", "signature") in got


def test_classical_sources_labelled_classical():
    r = scan(ED + """
    import hashlib
    def tx_id(msg):
        sk = Ed25519PrivateKey.generate()
        return hashlib.sha256(sk.sign(msg)).hexdigest()
    """)
    assert [(f.sink_kind, f.origin) for f in r.findings] == [("hash", "classical")]


# --------------------------------------------------------------------------------------- report
def _tree(tmp_path, files):
    for rel, src in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(src))
    return str(tmp_path)


def test_report_clean(tmp_path):
    root = _tree(tmp_path, {"app/ok.py": CLEAN[0], "svc/main.go": "package main\n"})
    rep = ts.scan(root)
    assert rep["taint_sinks_clean"] is True and rep["checked"] is True
    assert rep["sources_found"] == 2 and rep["files_with_sources"] == 1
    assert rep["not_checked"] == {"go": 1} and rep["findings"] == []
    for k in ("schema", "files_scanned", "files_unparsed", "caps", "counts", "constraints_ok", "sanctioned"):
        assert k in rep


def test_report_violation_is_deterministic(tmp_path):
    root = _tree(tmp_path, {"a.py": PQ_SIGN + """
    def f(sk, m, stored):
        return ml_dsa_65.sign(sk, m) == stored
    """})
    a, b = ts.to_json(ts.scan(root)), ts.to_json(ts.scan(root))
    assert a == b
    rep = json.loads(a)
    assert rep["taint_sinks_clean"] is False and rep["counts"]["equality"] == 1
    f = rep["findings"][0]
    assert f["id"].startswith("TS-") and f["file"] == "a.py" and f["origin"] == "pqc"


def test_unparsed_crypto_file_is_not_clean(tmp_path):
    root = _tree(tmp_path, {"broken.py": "from pqcrypto.sign import ml_dsa_65\ndef (:\n", "notes.py": "x = (\n"})
    rep = ts.scan(root)
    assert rep["taint_sinks_clean"] is False
    assert {u["file"]: u["crypto_import"] for u in rep["files_unparsed"]} == {"broken.py": True, "notes.py": False}


def test_cli_exit_code(tmp_path, capsys):
    root = _tree(tmp_path, {"ok.py": CLEAN[1]})
    assert ts.main([root]) == 0
    bad = _tree(tmp_path / "bad", {"b.py": PQ_SIGN + "    def f(sk, m):\n        return {ml_dsa_65.sign(sk, m)}\n"})
    out = tmp_path / "r.json"
    assert ts.main([bad, "--caps", "recommended", "--out", str(out)]) == 1
    assert json.loads(out.read_text())["caps"] == dict(sorted(ts.RECOMMENDED_CAPS.items()))


# ------------------------------------------------------------------ real-repo regressions (generalization pass)
def test_xwing_style_combiner_is_sanctioned_not_a_finding():
    """foundation-protocol's shipped X25519 -> hybrid migration: the combiner hashes public keys together with both
    shared secrets. That is transcript binding, not an identity derived from a public key."""
    src = textwrap.dedent("""
        import hashlib
        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        from pqcrypto.kem import ml_kem_768
        def _combine(ml_kem_secret, x25519_secret, ephemeral_public, recipient_public):
            return hashlib.sha3_256(ml_kem_secret + x25519_secret + ephemeral_public + recipient_public).digest()
        def seal(peer, pk):
            eph = X25519PrivateKey.generate()
            ct, ss = ml_kem_768.encaps(pk)
            epk = eph.public_key().public_bytes_raw()
            return _combine(ss, eph.exchange(peer), epk, pk)
        def fingerprint(pk):
            return hashlib.sha256(pk).hexdigest()
        def kid():
            pk, sk = ml_kem_768.keygen()
            return fingerprint(pk)
    """)
    res = ts.scan_source(src, "cryptor.py")
    uses = {(x["function"], x["use"]) for x in res.sanctioned}
    assert ("_combine", "kem_combiner") in uses
    assert [(f.function, f.sink_kind) for f in res.findings] == [("fingerprint", "hash")]   # a bare key hash still is


def test_utf8_bom_file_parses(tmp_path):
    (tmp_path / "svc.py").write_bytes(b"\xef\xbb\xbf" + b"from pqcrypto.sign import ml_dsa_65\nSEEN = {}\n"
                                      b"def f(sk, m):\n    s = ml_dsa_65.sign(sk, m)\n    SEEN[s] = m\n")
    rep = ts.scan(str(tmp_path))
    assert rep["files_unparsed"] == [] and rep["counts"]["map_key"] == 1


def test_salted_public_key_id_is_not_a_combiner():
    src = textwrap.dedent("""
        import hashlib
        from pqcrypto.kem import ml_kem_768
        SECRET_SALT = b"s"
        def kid(secret_salt):
            pk, sk = ml_kem_768.keygen()
            a = hashlib.sha256(pk + secret_salt).hexdigest()
            b = hashlib.sha256(SECRET_SALT + pk).digest()
            return a, b
    """)
    res = ts.scan_source(src, "ids.py")
    assert [(f.function, f.sink_kind) for f in res.findings] == [("kid", "hash"), ("kid", "hash")]
    assert res.sanctioned == []
