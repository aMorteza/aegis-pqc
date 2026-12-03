"""RFC 3161 timestamps on re-anchor records. An in-test TSA issues real tokens; nothing touches the network.

Every token check runs against BOTH implementations (aegis/rfc3161.py and the verbatim copy in
tools/aegis-verify.py), so the two cannot drift."""
import base64, datetime, hashlib, importlib.util, json, os, shutil, subprocess, sys
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from aegis import reanchor as ra2
from aegis import reanchor_artifact as ra3
from aegis import rfc3161 as R
from aegis.cli import main as cli_main

ROOT = os.path.join(os.path.dirname(__file__), "..")
VERIFIER = os.path.join(ROOT, "tools", "aegis-verify.py")
_spec = importlib.util.spec_from_file_location("aegis_verify_rfc3161", VERIFIER)
V = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(V)
IMPLS = {"engine": R, "standalone": V}
UTC = datetime.timezone.utc
TSA_URL = "https://tsa.invalid/tsr"

# ---- tiny DER encoder (independent of the code under test) -------------------------------------

def tlv(tag, c):
    n = len(c)
    if n < 0x80:
        return bytes([tag, n]) + c
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(b)]) + b + c


def seq(*x): return tlv(0x30, b"".join(x))
def set_of(*x): return tlv(0x31, b"".join(sorted(x)))
def octets(b): return tlv(0x04, b)
def integer(n): return tlv(0x02, n.to_bytes(n.bit_length() // 8 + 1, "big", signed=True))
def boolean(v): return tlv(0x01, b"\xff" if v else b"\x00")
def ctx(n, c): return tlv(0xA0 | n, c)
def gentime(dt): return tlv(0x18, dt.strftime("%Y%m%d%H%M%SZ").encode())


def oid(s):
    a = [int(x) for x in s.split(".")]
    out = b""
    for v in [40 * a[0] + a[1]] + a[2:]:
        chunk = [v & 0x7F]
        v >>= 7
        while v:
            chunk.append(0x80 | (v & 0x7F)); v >>= 7
        out += bytes(reversed(chunk))
    return tlv(0x06, out)


NULL = b"\x05\x00"
SHA256 = "2.16.840.1.101.3.4.2.1"
SIGNED_DATA, TSTINFO, DATA = "1.2.840.113549.1.7.2", "1.2.840.113549.1.9.16.1.4", "1.2.840.113549.1.7.1"
CT, MD, ESS1, ESS2 = "1.2.840.113549.1.9.3", "1.2.840.113549.1.9.4", "1.2.840.113549.1.9.16.2.12", "1.2.840.113549.1.9.16.2.47"


def attr(o, *vals): return seq(oid(o), set_of(*vals))


class TSA:
    """A real RFC 3161 TSA: CA-issued signing cert with a critical timeStamping EKU and signingCertificateV2."""

    def __init__(self, kind, eku_critical=True):
        self.kind = kind
        self.ca_key = ec.generate_private_key(ec.SECP256R1())
        self.key = rsa.generate_private_key(65537, 2048) if kind.startswith("rsa") else ec.generate_private_key(ec.SECP256R1())
        nb, na = datetime.datetime(2019, 1, 1, tzinfo=UTC), datetime.datetime(2036, 1, 1, tzinfo=UTC)
        ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Aegis Test TSA Root")])
        self.ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
                   .public_key(self.ca_key.public_key()).serial_number(1).not_valid_before(nb).not_valid_after(na)
                   .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                   .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
                   .add_extension(x509.SubjectKeyIdentifier.from_public_key(self.ca_key.public_key()), critical=False)
                   .sign(self.ca_key, hashes.SHA256()))
        self.cert = (x509.CertificateBuilder()
                     .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"Aegis Test TSA {kind}")]))
                     .issuer_name(ca_name).public_key(self.key.public_key()).serial_number(x509.random_serial_number())
                     .not_valid_before(nb).not_valid_after(na)
                     .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]), critical=eku_critical)
                     .add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
                     .add_extension(x509.SubjectKeyIdentifier.from_public_key(self.key.public_key()), critical=False)
                     .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(self.ca_key.public_key()), critical=False)
                     .sign(self.ca_key, hashes.SHA256()))
        self.cert_der = self.cert.public_bytes(serialization.Encoding.DER)
        self.fp = hashlib.sha256(self.cert_der).hexdigest()
        self.serial = 1
        self.requests = []

    def _sign(self, data):
        if self.kind == "rsa":
            return self.key.sign(data, padding.PKCS1v15(), hashes.SHA256()), seq(oid("1.2.840.113549.1.1.11"), NULL)
        if self.kind == "rsa-pss":
            params = seq(ctx(0, seq(oid(SHA256))), ctx(1, seq(oid("1.2.840.113549.1.1.8"), seq(oid(SHA256)))), ctx(2, integer(32)))
            return (self.key.sign(data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256()),
                    seq(oid("1.2.840.113549.1.1.10"), params))
        return self.key.sign(data, ec.ECDSA(hashes.SHA256())), seq(oid("1.2.840.10045.4.3.2"))

    def issue(self, payload, nonce=None, *, imprint=None, gen_time=None, outer_oid=SIGNED_DATA, econtent_oid=TSTINFO,
              ct_value=TSTINFO, extensions=None, signers=1, drop=(), dup=None, signed_attrs=True, ess="v2",
              ess_hash=None, tst_version=1, use_ski=False, extra_certs=(), accuracy=None):
        self.serial += 1
        gt = gen_time or datetime.datetime.now(UTC).replace(microsecond=0)
        tst = (integer(tst_version) + oid("1.3.6.1.4.1.99999.1") +
               seq(seq(oid(SHA256), NULL), octets(imprint if imprint is not None else hashlib.sha256(payload).digest())) +
               integer(self.serial) + gentime(gt) + (accuracy or b"") + (integer(nonce) if nonce is not None else b"") +
               (ctx(1, b"".join(extensions)) if extensions else b""))
        tst = seq(tst)
        ess_attr = (attr(ESS2, seq(seq(seq(octets(ess_hash or hashlib.sha256(self.cert_der).digest())))))
                    if ess == "v2" else attr(ESS1, seq(seq(seq(octets(ess_hash or hashlib.sha1(self.cert_der).digest()))))))
        attrs = {CT: attr(CT, oid(ct_value)), MD: attr(MD, octets(hashlib.sha256(tst).digest())), "ess": ess_attr}
        for k in drop:
            attrs.pop(k)
        items = list(attrs.values()) + ([attrs[dup]] if dup else [])
        sa = set_of(*items) if dup is None else tlv(0x31, b"".join(items))
        sig, sigalg = self._sign(sa if signed_attrs else tst)
        sid = (tlv(0x80, self.cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value.digest) if use_ski
               else seq(self.cert.issuer.public_bytes(), integer(self.cert.serial_number)))
        si = seq(integer(3 if use_ski else 1), sid, seq(oid(SHA256), NULL),
                 (b"\xa0" + sa[1:]) if signed_attrs else b"", sigalg, octets(sig))
        sd = seq(integer(3), set_of(seq(oid(SHA256), NULL)), seq(oid(econtent_oid), ctx(0, octets(tst))),
                 ctx(0, self.cert_der + b"".join(extra_certs)), tlv(0x31, si * signers))
        return seq(oid(outer_oid), ctx(0, sd))

    def respond(self, req, **kw):
        """TimeStampReq -> TimeStampResp, as a TSA would."""
        kids = R.der_seq(R.der_parse(req))
        imprint = R.der_seq(kids[1])
        assert R.der_hash(imprint[0]) == "sha256" and R.der_int(kids[0]) == 1
        nonce = R.der_int(kids[2])
        assert R.der_bool(kids[3]) is True  # certReq
        self.requests.append(req)
        kw.setdefault("imprint", R.der_prim(imprint[1], 0x04, "imprint"))
        tok = self.issue(None, nonce, **kw)
        return seq(seq(integer(0)), tok)

    def transport(self, **kw):
        def send(url, req):
            assert url == TSA_URL
            return self.respond(req, **kw)
        return send


@pytest.fixture(scope="module")
def tsas():
    return {k: TSA(k) for k in ("rsa", "rsa-pss", "ec")}


@pytest.fixture(params=sorted(IMPLS))
def impl(request):
    return IMPLS[request.param]


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """Any accidental real request fails the test."""
    import urllib.request

    def boom(*a, **k):
        raise AssertionError("network access in tests")
    monkeypatch.setattr(urllib.request, "urlopen", boom)


PAYLOAD = b"AEGIS-REANCHOR-1|" + b"ab" * 32 + b"|2026-12-03T00:00:00+00:00|evidence.log"


def _bools(c):
    return {k: v for k, v in c.items() if k.startswith("rfc3161_") and k not in R.RFC3161_INFO_KEYS}


def _verify(impl, tok, tsa, payload=PAYLOAD, nonce=None, pins=None):
    c = impl.rfc3161_verify_token(tok, payload, nonce, [tsa.fp] if pins is None else pins)
    return impl.rfc3161_ok(c), c


# ---- known good ---------------------------------------------------------------------------------

@pytest.mark.parametrize("kind", ["rsa", "rsa-pss", "ec"])
def test_known_good_token(impl, tsas, kind):
    t = tsas[kind]
    ok, c = _verify(impl, t.issue(PAYLOAD, 42), t, nonce="42")
    assert ok, c
    assert set(_bools(c)) == {"rfc3161_token_well_formed", "rfc3161_imprint_matches", "rfc3161_nonce_matches",
                              "rfc3161_tsa_pinned", "rfc3161_message_digest_matches", "rfc3161_signing_cert_bound",
                              "rfc3161_signature_valid", "rfc3161_tsa_cert_usage"}
    assert c["rfc3161_tsa_cert_sha256"] == t.fp
    assert datetime.datetime.fromisoformat(c["rfc3161_gen_time"]).tzinfo is not None


def test_ess_v1_and_ski_signer_identifier_accepted(impl, tsas):
    t = tsas["ec"]
    assert _verify(impl, t.issue(PAYLOAD, ess="v1"), t)[0]
    assert _verify(impl, t.issue(PAYLOAD, use_ski=True), t)[0]


def test_fingerprint_pin_accepts_colons_and_case(impl, tsas):
    t = tsas["ec"]
    pin = ":".join(t.fp[i:i + 2] for i in range(0, 64, 2)).upper()
    assert _verify(impl, t.issue(PAYLOAD), t, pins=[pin])[0]


# ---- known bad ----------------------------------------------------------------------------------

def test_wrong_imprint(impl, tsas):
    t = tsas["ec"]
    ok, c = _verify(impl, t.issue(PAYLOAD + b"x"), t)
    assert not ok and c["rfc3161_imprint_matches"] is False and c["rfc3161_signature_valid"] is True


def test_wrong_nonce(impl, tsas):
    t = tsas["ec"]
    ok, c = _verify(impl, t.issue(PAYLOAD, 7), t, nonce="8")
    assert not ok and c["rfc3161_nonce_matches"] is False


def test_recorded_nonce_missing_from_token(impl, tsas):
    t = tsas["ec"]
    ok, c = _verify(impl, t.issue(PAYLOAD), t, nonce="8")
    assert not ok and c["rfc3161_nonce_matches"] is False


def test_unpinned_tsa(impl, tsas):
    t, other = tsas["ec"], tsas["rsa"]
    for pins in ([], [other.fp]):
        ok, c = _verify(impl, t.issue(PAYLOAD), t, pins=pins)
        assert not ok and c["rfc3161_tsa_pinned"] is False and c["rfc3161_signature_valid"] is True


@pytest.mark.parametrize("kind", ["rsa", "rsa-pss", "ec"])
def test_tampered_signature(impl, tsas, kind):
    t = tsas[kind]
    tok = bytearray(t.issue(PAYLOAD))
    tok[-1] ^= 0x01  # the signature is the last field of the only SignerInfo
    ok, c = _verify(impl, bytes(tok), t)
    assert not ok and c.get("rfc3161_signature_valid") is not True


def test_tampered_gen_time(impl, tsas):
    t = tsas["ec"]
    gt = datetime.datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
    tok = t.issue(PAYLOAD, gen_time=gt)
    forged = tok.replace(b"20260601120000Z", b"20250601120000Z")
    assert forged != tok
    ok, c = _verify(impl, forged, t)
    assert not ok and c["rfc3161_message_digest_matches"] is False
    assert c["rfc3161_gen_time"].startswith("2025-06-01")   # reported, but the verdict fails


def test_truncated_at_every_offset(impl, tsas):
    t = tsas["ec"]
    tok = t.issue(PAYLOAD, 5)
    for n in range(len(tok)):
        ok, c = _verify(impl, tok[:n], t, nonce="5")
        assert not ok and c["rfc3161_token_well_formed"] is False, n


@pytest.mark.parametrize("blob", [b"", b"\x00", b"\x30\x80\x00\x00", b"\x30\x84\xff\xff\xff\xff", b"garbage" * 40,
                                  bytes(range(256)), b"\x30\x03\x02\x01\x01trailing", "not-bytes", None, 12])
def test_garbage_der(impl, tsas, blob):
    ok, c = _verify(impl, blob, tsas["ec"])
    assert not ok and c["rfc3161_token_well_formed"] is False


def test_trailing_bytes_after_token(impl, tsas):
    t = tsas["ec"]
    ok, c = _verify(impl, t.issue(PAYLOAD) + b"\x00", t)
    assert not ok and c["rfc3161_token_well_formed"] is False


@pytest.mark.parametrize("kw", [{"outer_oid": DATA}, {"econtent_oid": DATA}, {"ct_value": DATA}])
def test_wrong_content_type(impl, tsas, kw):
    t = tsas["ec"]
    ok, c = _verify(impl, t.issue(PAYLOAD, **kw), t)
    assert not ok and c["rfc3161_token_well_formed"] is False


def test_bad_tstinfo_version(impl, tsas):
    t = tsas["ec"]
    assert not _verify(impl, t.issue(PAYLOAD, tst_version=2), t)[0]


def test_gen_time_outside_cert_validity(impl, tsas):
    t = tsas["ec"]
    ok, c = _verify(impl, t.issue(PAYLOAD, gen_time=datetime.datetime(2040, 1, 1, tzinfo=UTC)), t)
    assert not ok and c["rfc3161_tsa_cert_usage"] is False


def test_ess_cert_hash_mismatch(impl, tsas):
    t = tsas["ec"]
    ok, c = _verify(impl, t.issue(PAYLOAD, ess_hash=b"\x00" * 32), t)
    assert not ok and c["rfc3161_signing_cert_bound"] is False


def test_never_raises_on_random_mutations(impl, tsas):
    t = tsas["rsa"]
    tok = t.issue(PAYLOAD, 9)
    for i in range(0, len(tok), 3):
        b = bytearray(tok)
        b[i] ^= 0xFF
        ok, _ = _verify(impl, bytes(b), t, nonce="9")
        assert not ok, i


# ---- parser fail-open review (step 7) -----------------------------------------------------------

def test_unknown_critical_extension_fails(impl, tsas):
    t = tsas["ec"]
    crit = seq(oid("1.3.6.1.4.1.99999.7"), boolean(True), octets(b"\x05\x00"))
    ok, c = _verify(impl, t.issue(PAYLOAD, extensions=[crit]), t)
    assert not ok and c["rfc3161_token_well_formed"] is False and "critical" in c["rfc3161_error"]


def test_non_critical_extension_accepted(impl, tsas):
    t = tsas["ec"]
    assert _verify(impl, t.issue(PAYLOAD, extensions=[seq(oid("1.3.6.1.4.1.99999.7"), octets(b"\x05\x00"))]), t)[0]


def test_multiple_signers_fail(impl, tsas):
    t = tsas["ec"]
    ok, c = _verify(impl, t.issue(PAYLOAD, signers=2), t)
    assert not ok and "exactly one SignerInfo" in c["rfc3161_error"]


@pytest.mark.parametrize("drop", [CT, MD, "ess"])
def test_missing_signed_attribute_fails(impl, tsas, drop):
    t = tsas["ec"]
    ok, c = _verify(impl, t.issue(PAYLOAD, drop=(drop,)), t)
    assert not ok and c["rfc3161_token_well_formed"] is False


@pytest.mark.parametrize("dup", [CT, MD])
def test_duplicate_signed_attribute_fails(impl, tsas, dup):
    t = tsas["ec"]
    ok, c = _verify(impl, t.issue(PAYLOAD, dup=dup), t)
    assert not ok and "duplicate" in c["rfc3161_error"]


def test_absent_signed_attrs_fails(impl, tsas):
    """A signature directly over eContent (no signed attributes) is never accepted as a fallback."""
    t = tsas["ec"]
    ok, c = _verify(impl, t.issue(PAYLOAD, signed_attrs=False), t)
    assert not ok and c["rfc3161_token_well_formed"] is False


def test_ambiguous_signer_certificate_fails(impl, tsas):
    t = tsas["ec"]
    ok, c = _verify(impl, t.issue(PAYLOAD, extra_certs=[t.cert_der]), t)
    assert not ok and "exactly one signer certificate" in c["rfc3161_error"]


def test_unrelated_pinned_cert_in_token_does_not_help(impl, tsas):
    """Pinning is by the cert that actually signed (matched by sid), not any cert carried in the token."""
    t, other = tsas["ec"], tsas["rsa"]
    ok, c = _verify(impl, t.issue(PAYLOAD, extra_certs=[other.cert_der]), t, pins=[other.fp])
    assert not ok and c["rfc3161_tsa_pinned"] is False


def test_cutoff_uses_gen_time_plus_accuracy(impl, tsas):
    """A token only says the time is within genTime +/- accuracy: the cutoff must hold for genTime + accuracy."""
    t = tsas["ec"]
    gt = datetime.datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
    cutoff = "2026-06-01T12:00:30+00:00"
    for acc, want in ((seq(integer(60)), False), (seq(integer(10), tlv(0x80, b"\x01\xf4")), True), (None, True)):
        ok, c = _verify(impl, t.issue(PAYLOAD, gen_time=gt, accuracy=acc), t)
        assert ok, c
        impl.rfc3161_apply_cutoff(c, "2000-01-01T00:00:00+00:00", cutoff)
        assert c["anchored_not_after_time_source"] == "rfc3161_gen_time"
        assert c["anchored_not_after_cutoff"] is want, (acc, c)
    _, c = _verify(impl, t.issue(PAYLOAD, gen_time=gt, accuracy=seq(integer(10), tlv(0x80, b"\x01\xf4"))), t)
    assert c["rfc3161_gen_time_latest"] == "2026-06-01T12:00:10.500000+00:00"


@pytest.mark.parametrize("acc", [seq(tlv(0x80, b"\x00")), seq(tlv(0x81, b"\x03\xe8")), seq(integer(-1)),
                                 seq(tlv(0x80, b"\x01"), integer(1)), seq(oid("1.2.3"))])
def test_bad_accuracy_fails(impl, tsas, acc):
    t = tsas["ec"]
    ok, c = _verify(impl, t.issue(PAYLOAD, accuracy=acc), t)
    assert not ok and c["rfc3161_token_well_formed"] is False


def test_non_critical_timestamping_eku_fails(impl):
    t = TSA("ec", eku_critical=False)
    ok, c = _verify(impl, t.issue(PAYLOAD), t)
    assert not ok and c["rfc3161_tsa_cert_usage"] is False and c["rfc3161_signature_valid"] is True


# ---- parity between engine and standalone verifier -----------------------------------------------

def _block(path):
    s = open(path).read()
    return s[s.index("# ---- BEGIN SHARED RFC3161"):s.index("# ---- END SHARED RFC3161 ----")]


def test_shared_block_is_verbatim():
    assert _block(os.path.join(ROOT, "aegis", "rfc3161.py")) == _block(VERIFIER)


# ---- engine: issuing ----------------------------------------------------------------------------

def test_request_shape(tsas):
    t = tsas["ec"]
    field = R.timestamp(PAYLOAD, TSA_URL, t.transport())
    req = t.requests[-1]
    kids = R.der_seq(R.der_parse(req))
    assert R.der_prim(R.der_seq(kids[1])[1], 0x04, "") == hashlib.sha256(PAYLOAD).digest()
    assert str(R.der_int(kids[2])) == field["nonce"] and R.der_bool(kids[3]) is True
    assert set(field) == {"tsa_url", "hash_alg", "nonce", "token_b64"} and field["hash_alg"] == "sha256"


def test_issue_refuses_bad_responses(tsas):
    t = tsas["ec"]
    with pytest.raises(R.TimestampError, match="nonce"):
        R.timestamp(PAYLOAD, TSA_URL, lambda u, r: seq(seq(integer(0)), t.issue(PAYLOAD, 1)))
    with pytest.raises(R.TimestampError, match="imprint"):
        R.timestamp(PAYLOAD, TSA_URL, t.transport(imprint=b"\x00" * 32))
    with pytest.raises(R.TimestampError, match="PKIStatus 2"):
        R.timestamp(PAYLOAD, TSA_URL, lambda u, r: seq(seq(integer(2))))
    with pytest.raises(R.TimestampError):
        R.timestamp(PAYLOAD, TSA_URL, lambda u, r: b"garbage")
    with pytest.raises(R.TimestampError, match="http"):
        R.http_transport("file:///etc/passwd", b"")


def test_default_transport_uses_urllib_and_is_blocked_in_tests():
    with pytest.raises(R.TimestampError, match="network access in tests"):
        R.timestamp(PAYLOAD, TSA_URL)


# ---- format 2 end to end ------------------------------------------------------------------------

@pytest.fixture
def pq(aegis_home):
    return [aegis_home["anchor_ml"], aegis_home["anchor_slh"]]


def test_format2_with_token_verifies_in_both(tsas, pq):
    t = tsas["rsa"]
    rec = ra2.reanchor(b"evidence bytes", "ev.log", tsa_url=TSA_URL, tsa_transport=t.transport())
    assert rec["anchor_version"] == "2" and rec["payload"].startswith("AEGIS-REANCHOR-1|")
    c = ra2.verify_anchor(rec, b"evidence bytes", pq, [t.fp])
    assert c["verdict"].startswith("ANCHORED") and c["rfc3161_signature_valid"] and c["rfc3161_gen_time"], c
    ok, c2 = V.verify_anchor(rec, b"evidence bytes", set(pq), {t.fp})
    assert ok, c2
    assert {k: v for k, v in c.items() if k != "verdict"} == c2


def test_format2_token_present_but_unpinned_fails(tsas, pq, monkeypatch):
    monkeypatch.delenv("AEGIS_TSA_TRUSTED_CERTS", raising=False)
    t = tsas["ec"]
    rec = ra2.reanchor(b"e", "e", tsa_url=TSA_URL, tsa_transport=t.transport())
    c = ra2.verify_anchor(rec, b"e", pq)
    assert c["verdict"] == "FAILED" and c["rfc3161_tsa_pinned"] is False
    assert not V.verify_anchor(rec, b"e", set(pq))[0]
    monkeypatch.setenv("AEGIS_TSA_TRUSTED_CERTS", t.fp.upper())
    assert ra2.verify_anchor(rec, b"e", pq)["verdict"].startswith("ANCHORED")


def test_format2_token_for_other_evidence_fails(tsas, pq):
    t = tsas["ec"]
    a = ra2.reanchor(b"one", "x", tsa_url=TSA_URL, tsa_transport=t.transport())
    b = ra2.reanchor(b"two", "x", tsa_url=TSA_URL, tsa_transport=t.transport())
    a["rfc3161"] = b["rfc3161"]   # graft a valid token for different evidence
    c = ra2.verify_anchor(a, b"one", pq, [t.fp])
    assert c["verdict"] == "FAILED" and c["rfc3161_imprint_matches"] is False


@pytest.mark.parametrize("field", ["not-a-dict", {"hash_alg": "sha1", "token_b64": "AA=="},
                                   {"hash_alg": "sha256", "token_b64": "!!!"}, {"hash_alg": "sha256"},
                                   {"hash_alg": "sha256", "token_b64": "AA==", "nonce": 5}])
def test_format2_malformed_field_fails(tsas, pq, field):
    rec = ra2.reanchor(b"e", "e")
    rec["rfc3161"] = field
    assert ra2.verify_anchor(rec, b"e", pq, [tsas["ec"].fp])["verdict"] == "FAILED"
    assert not V.verify_anchor(rec, b"e", set(pq), {tsas["ec"].fp})[0]


def test_format2_altered_recorded_nonce_fails(tsas, pq):
    t = tsas["ec"]
    rec = ra2.reanchor(b"e", "e", tsa_url=TSA_URL, tsa_transport=t.transport())
    rec["rfc3161"]["nonce"] = str(int(rec["rfc3161"]["nonce"]) + 1)
    c = ra2.verify_anchor(rec, b"e", pq, [t.fp])
    assert c["verdict"] == "FAILED" and c["rfc3161_nonce_matches"] is False


def test_record_without_token_unchanged(pq):
    rec = ra2.reanchor(b"plain", "p")
    assert "rfc3161" not in rec
    c = ra2.verify_anchor(rec, b"plain", pq)
    assert c["verdict"].startswith("ANCHORED") and not any(k.startswith("rfc3161") for k in c)
    ok, c2 = V.verify_anchor(rec, b"plain", set(pq))
    assert ok and not any(k.startswith("rfc3161") for k in c2)


def test_cutoff_prefers_tsa_gen_time(tsas, pq, monkeypatch):
    """A signer that backdates its own clock passes the cutoff without a token, and fails it with one."""
    t = tsas["ec"]
    monkeypatch.setattr(ra2.keystore, "now", lambda: "2020-01-01T00:00:00+00:00")
    rec = ra2.reanchor(b"late", "l", tsa_url=TSA_URL, tsa_transport=t.transport())
    cutoff = "2021-01-01T00:00:00+00:00"
    plain = {k: v for k, v in rec.items() if k != "rfc3161"}
    c = ra2.verify_anchor(plain, b"late", pq, [], cutoff)   # no TSA pinned: the signer's clock is all there is
    assert c["verdict"].startswith("ANCHORED") and c["anchored_not_after_time_source"] == "signer_clock"
    c = ra2.verify_anchor(rec, b"late", pq, [t.fp], cutoff)
    assert c["verdict"] == "FAILED" and c["anchored_not_after_cutoff"] is False
    assert c["anchored_not_after_time_source"] == "rfc3161_gen_time"
    ok, c2 = V.verify_anchor(rec, b"late", set(pq), {t.fp}, cutoff)
    assert not ok and c2["anchored_not_after_time_source"] == "rfc3161_gen_time"
    ok, c3 = V.verify_anchor(rec, b"late", set(pq), {t.fp}, "2999-01-01T00:00:00+00:00")
    assert ok and c3["anchored_not_after_cutoff"] is True


# ---- --require-tsa: the token is unsigned, so stripping it must be detectable ---------------------

def _strip(rec):
    return {k: v for k, v in rec.items() if k != "rfc3161"}


def test_stripped_token_passes_without_require_tsa(tsas, pq):
    """Documented behaviour: without --require-tsa (and without a cutoff + TSA pin) a stripped record still verifies."""
    t = tsas["ec"]
    rec = ra2.reanchor(b"s", "s", tsa_url=TSA_URL, tsa_transport=t.transport())
    c = ra2.verify_anchor(_strip(rec), b"s", pq, [t.fp])
    assert c["verdict"].startswith("ANCHORED") and "rfc3161_required" not in c
    assert V.verify_anchor(_strip(rec), b"s", set(pq), {t.fp})[0]


def test_require_tsa_fails_stripped_untrusted_and_passes_good(tsas, pq):
    t = tsas["ec"]
    rec = ra2.reanchor(b"s", "s", tsa_url=TSA_URL, tsa_transport=t.transport())
    def engine(r, pins):
        c = ra2.verify_anchor(r, b"s", pq, pins, require_tsa=True)
        return c.pop("verdict").startswith("ANCHORED"), c
    for verify in (engine, lambda r, pins: V.verify_anchor(r, b"s", set(pq), set(pins), require_tsa=True)):
        ok, c = verify(_strip(rec), [t.fp])
        assert not ok and c["rfc3161_required"] is False
        ok, c = verify(rec, [tsas["rsa"].fp])           # token present, TSA not pinned
        assert not ok and c["rfc3161_required"] is False
        ok, c = verify(rec, [t.fp])
        assert ok and c["rfc3161_required"] is True, c


def test_cutoff_with_tsa_pin_implies_require_tsa(tsas, pq, monkeypatch):
    """A backdated signer clock cannot pass a cutoff by stripping the token once the verifier has pinned a TSA."""
    t = tsas["ec"]
    monkeypatch.setattr(ra2.keystore, "now", lambda: "2020-01-01T00:00:00+00:00")
    rec = ra2.reanchor(b"late", "l", tsa_url=TSA_URL, tsa_transport=t.transport())
    cutoff = "2021-01-01T00:00:00+00:00"
    c = ra2.verify_anchor(_strip(rec), b"late", pq, [t.fp], cutoff)
    assert c["verdict"] == "FAILED" and c["rfc3161_required"] is False
    assert c["anchored_not_after_cutoff"] is True     # the self-asserted clock alone would have passed
    ok, c = V.verify_anchor(_strip(rec), b"late", set(pq), {t.fp}, cutoff)
    assert not ok and c["rfc3161_required"] is False
    ok, c = V.verify_anchor(_strip(rec), b"late", set(pq), set(), cutoff)   # no TSA pinned: no implication
    assert ok and "rfc3161_required" not in c


def test_require_tsa_format3(tsas, pq, sbom):
    t, vendor = tsas["ec"], Ed25519PrivateKey.generate()
    raw, cfp = _ed(vendor)
    rec = ra3.reanchor_artifact(sbom, "sbom.cdx.json", raw, vendor.sign(sbom), [cfp],
                                tsa_url=TSA_URL, tsa_transport=t.transport())
    ok, c = V.verify_reanchor_artifact(rec, sbom, set(pq), {cfp}, None, {t.fp}, True)
    assert ok and c["rfc3161_required"] is True
    assert V.verify_reanchor_artifact(_strip(rec), sbom, set(pq), {cfp}, None, {t.fp}, False)[0]
    ok, c = V.verify_reanchor_artifact(_strip(rec), sbom, set(pq), {cfp}, None, {t.fp}, True)
    assert not ok and c["rfc3161_required"] is False
    ok, c = V.verify_reanchor_artifact(_strip(rec), sbom, set(pq), {cfp}, "2999-01-01T00:00:00+00:00", {t.fp})
    assert not ok and c["rfc3161_required"] is False


def test_require_tsa_clis(tsas, pq, tmp_path, monkeypatch):
    t = tsas["ec"]
    monkeypatch.setattr(R, "TRANSPORT", t.transport())
    ev = tmp_path / "evidence.log"; ev.write_bytes(b"line\n")
    assert cli_main(["reanchor", str(ev), "--tsa", TSA_URL]) == 0
    anchor = str(ev) + ".anchor.json"
    stripped = tmp_path / "stripped.json"
    with open(anchor) as f:
        stripped.write_text(json.dumps(_strip(json.load(f))))
    trust = ["--trust", pq[0], "--trust", pq[1]]
    assert cli_main(["reanchor", "verify", anchor, str(ev), *trust, "--tsa-trust", t.fp, "--require-tsa"]) == 0
    assert cli_main(["reanchor", "verify", str(stripped), str(ev), *trust]) == 0
    assert cli_main(["reanchor", "verify", str(stripped), str(ev), *trust, "--require-tsa"]) == 1
    assert cli_main(["reanchor", "verify", str(stripped), str(ev), *trust, "--tsa-trust", t.fp,
                     "--anchored-not-after", "2999-01-01T00:00:00Z"]) == 1
    v = tmp_path / "v.py"; shutil.copy(VERIFIER, v)

    def run(*a):
        r = subprocess.run([sys.executable, "-I", str(v), *a], capture_output=True, text=True, timeout=120, cwd=tmp_path)
        assert "Traceback" not in r.stdout + r.stderr
        return r.returncode, r.stdout
    assert run("anchor", anchor, str(ev), *trust, "--tsa-trust", t.fp, "--require-tsa")[0] == 0
    assert run("anchor", str(stripped), str(ev), *trust)[0] == 0
    code, out = run("anchor", str(stripped), str(ev), *trust, "--require-tsa")
    assert code == 1 and '"rfc3161_required": false' in out
    assert run("anchor", str(stripped), str(ev), *trust, "--tsa-trust", t.fp,
               "--anchored-not-after", "2999-01-01T00:00:00Z")[0] == 1
    assert run("bundle", "x.json", *trust, "--require-tsa")[0] == 2


# ---- format 3 end to end ------------------------------------------------------------------------

@pytest.fixture(scope="module")
def sbom():
    return open(os.path.join(ROOT, "examples", "reanchor-artifact", "sbom.cdx.json"), "rb").read()


def _ed(sk):
    raw = sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return raw, hashlib.sha3_256(raw).hexdigest()


def test_format3_with_token(tsas, pq, sbom):
    t, vendor = tsas["rsa-pss"], Ed25519PrivateKey.generate()
    raw, cfp = _ed(vendor)
    rec = ra3.reanchor_artifact(sbom, "sbom.cdx.json", raw, vendor.sign(sbom), [cfp],
                                tsa_url=TSA_URL, tsa_transport=t.transport())
    assert rec["anchor_version"] == "3" and "rfc3161" not in rec["statement"]
    ok, c = V.verify_reanchor_artifact(rec, sbom, set(pq), {cfp}, "2999-01-01T00:00:00+00:00", {t.fp})
    assert ok and c["anchored_not_after_time_source"] == "rfc3161_gen_time", c
    ok, c = V.verify_reanchor_artifact(rec, sbom, set(pq), {cfp}, None, set())
    assert not ok and c["rfc3161_tsa_pinned"] is False
    tampered = json.loads(json.dumps(rec))
    tok = bytearray(base64.b64decode(tampered["rfc3161"]["token_b64"])); tok[-1] ^= 1
    tampered["rfc3161"]["token_b64"] = base64.b64encode(bytes(tok)).decode()
    assert not V.verify_reanchor_artifact(tampered, sbom, set(pq), {cfp}, None, {t.fp})[0]


# ---- CLIs ---------------------------------------------------------------------------------------

def test_cli_reanchor_tsa_and_standalone_verify(tsas, pq, tmp_path, monkeypatch, capsys):
    t = tsas["ec"]
    monkeypatch.setattr(R, "TRANSPORT", t.transport())
    ev = tmp_path / "evidence.log"; ev.write_bytes(b"audit log line\n")
    assert cli_main(["reanchor", str(ev), "--tsa", TSA_URL]) == 0
    assert t.fp in capsys.readouterr().out   # the fingerprint to pin is printed
    anchor = str(ev) + ".anchor.json"
    base = ["reanchor", "verify", anchor, str(ev), "--trust", pq[0], "--trust", pq[1]]
    assert cli_main(base + ["--tsa-trust", t.fp]) == 0
    assert cli_main(base) == 1
    assert cli_main(base + ["--tsa-trust", t.fp, "--anchored-not-after", "2000-01-01T00:00:00Z"]) == 1
    assert cli_main(base + ["--anchored-not-after", "2030-01-01"]) == 2
    v = tmp_path / "v.py"; shutil.copy(VERIFIER, v)

    def run(*extra):
        r = subprocess.run([sys.executable, "-I", str(v), "anchor", anchor, str(ev), "--trust", pq[0], "--trust", pq[1], *extra],
                           capture_output=True, text=True, timeout=120, cwd=tmp_path, env={"PATH": os.environ.get("PATH", "")})
        assert "Traceback" not in r.stdout + r.stderr
        return r.returncode, r.stdout
    code, out = run("--tsa-trust", t.fp)
    assert code == 0 and '"rfc3161_gen_time"' in out and out.rstrip().endswith("VERIFIED")
    assert run()[0] == 1
    assert run("--tsa-trust", tsas["rsa"].fp)[0] == 1
    assert run("--tsa-trust", "nothex")[0] == 2
    assert run("--tsa-trust", t.fp, "--anchored-not-after", "2000-01-01T00:00:00Z")[0] == 1


def test_cli_tsa_failure_writes_nothing(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(R, "TRANSPORT", lambda u, r: seq(seq(integer(2))))
    ev = tmp_path / "e.log"; ev.write_bytes(b"x")
    assert cli_main(["reanchor", str(ev), "--tsa", TSA_URL]) == 1
    assert "REFUSED" in capsys.readouterr().out and not os.path.exists(str(ev) + ".anchor.json")


def test_cli_reanchor_artifact_tsa_failure_writes_nothing(tmp_path, monkeypatch, sbom):
    vendor = Ed25519PrivateKey.generate()
    raw, cfp = _ed(vendor)
    (tmp_path / "s.json").write_bytes(sbom)
    (tmp_path / "s.sig").write_bytes(vendor.sign(sbom))
    (tmp_path / "k.pub").write_bytes(raw)
    monkeypatch.setattr(R, "TRANSPORT", lambda u, r: b"\x30\x00")
    args = ["reanchor-artifact", str(tmp_path / "s.json"), "--sig", str(tmp_path / "s.sig"), "--classical-key",
            str(tmp_path / "k.pub"), "--classical-trust", cfp, "--tsa", TSA_URL]
    assert cli_main(args) == 1
    assert not any(p.name.endswith(".reanchor.json") or "tnfl" in p.name for p in tmp_path.iterdir())


# ---- interop: openssl accepts our test TSA's tokens ---------------------------------------------

def _openssl():
    for c in ("/opt/homebrew/bin/openssl", "/usr/local/bin/openssl", shutil.which("openssl")):
        if c and os.path.exists(c):
            try:
                v = subprocess.run([c, "version"], capture_output=True, text=True, timeout=10).stdout
            except OSError:
                continue
            if v.startswith("OpenSSL") and subprocess.run([c, "ts", "-help"], capture_output=True).returncode in (0, 1):
                return c
    return None


@pytest.mark.parametrize("kind", ["rsa", "rsa-pss", "ec"])
def test_openssl_ts_verify_accepts_test_token(tsas, tmp_path, kind):
    exe = _openssl()
    if not exe:
        pytest.skip("OpenSSL with `ts` not available (LibreSSL is not used for this cross-check)")
    t = tsas[kind]
    (tmp_path / "payload.bin").write_bytes(PAYLOAD)
    (tmp_path / "tok.der").write_bytes(t.issue(PAYLOAD, 77))
    (tmp_path / "ca.pem").write_bytes(t.ca.public_bytes(serialization.Encoding.PEM))
    if kind == "rsa-pss":
        # `openssl ts -verify` goes through the legacy PKCS7 code, which only does RSA PKCS#1 v1.5; the CMS code
        # verifies the same SignedData (signature over the signed attributes, messageDigest, timestamping purpose).
        cmd = [exe, "cms", "-verify", "-inform", "DER", "-in", "tok.der", "-CAfile", "ca.pem",
               "-purpose", "timestampsign", "-out", "tst.der"]
        r = subprocess.run(cmd, cwd=tmp_path, capture_output=True, text=True, timeout=60)
        assert r.returncode == 0 and "Verification successful" in r.stderr + r.stdout, r.stdout + r.stderr
        assert hashlib.sha256(PAYLOAD).digest() in (tmp_path / "tst.der").read_bytes()
        return
    cmd = [exe, "ts", "-verify", "-data", "payload.bin", "-in", "tok.der", "-token_in", "-CAfile", "ca.pem"]
    r = subprocess.run(cmd, cwd=tmp_path, capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and "Verification: OK" in r.stdout, r.stdout + r.stderr
    (tmp_path / "payload.bin").write_bytes(PAYLOAD + b"x")
    r = subprocess.run(cmd, cwd=tmp_path, capture_output=True, text=True, timeout=60)
    assert r.returncode != 0


@pytest.mark.parametrize("kind", ["rsa", "ec"])
def test_openssl_issued_token_accepted(tsas, tmp_path, kind, pq):
    """An independent issuer: `openssl ts -reply` answers the engine's own TimeStampReq. Its tokens carry fields our
    test TSA does not emit (signingTime, ESS issuerSerial, accuracy, ordering, the tsa name)."""
    exe = _openssl()
    if not exe:
        pytest.skip("OpenSSL with `ts` not available (LibreSSL is not used for this cross-check)")
    t = tsas[kind]
    (tmp_path / "tsa.pem").write_bytes(t.cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "tsa.key").write_bytes(t.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                           serialization.NoEncryption()))
    (tmp_path / "serial").write_text("01\n")
    (tmp_path / "tsa.cnf").write_text(
        "[ tsa ]\ndefault_tsa = tsa1\n[ tsa1 ]\nserial = ./serial\nsigner_cert = ./tsa.pem\nsigner_key = ./tsa.key\n"
        "signer_digest = sha256\ndefault_policy = 1.2.3.4.1\ndigests = sha256\n"
        "accuracy = secs:1, millisecs:500, microsecs:100\nordering = yes\ntsa_name = yes\n"
        "ess_cert_id_chain = no\ness_cert_id_alg = sha256\n")

    def openssl_tsa(url, req):
        (tmp_path / "req.tsq").write_bytes(req)
        r = subprocess.run([exe, "ts", "-reply", "-config", "tsa.cnf", "-queryfile", "req.tsq", "-out", "resp.tsr"],
                           cwd=tmp_path, capture_output=True, text=True, timeout=60)
        assert r.returncode == 0, r.stdout + r.stderr
        return (tmp_path / "resp.tsr").read_bytes()

    rec = ra2.reanchor(b"openssl evidence", "o", tsa_url=TSA_URL, tsa_transport=openssl_tsa)
    tok = base64.b64decode(rec["rfc3161"]["token_b64"])
    for impl in IMPLS.values():
        c = impl.rfc3161_verify_token(tok, rec["payload"].encode(), rec["rfc3161"]["nonce"], [t.fp])
        assert impl.rfc3161_ok(c), c
        assert c["rfc3161_gen_time_latest"] > c["rfc3161_gen_time"]   # accuracy honoured
    assert ra2.verify_anchor(rec, b"openssl evidence", pq, [t.fp])["verdict"].startswith("ANCHORED")
    assert V.verify_anchor(rec, b"openssl evidence", set(pq), {t.fp})[0]
