"""Anchor format 3: re-anchor an Ed25519-signed CycloneDX SBOM. Every forgery must FAIL."""
import base64, copy, hashlib, importlib.util, json, os
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from aegis import reanchor_artifact as ra
from aegis.cli import main as cli_main
from aegis.reanchor import reanchor as reanchor_v2

ROOT = os.path.join(os.path.dirname(__file__), "..")
SBOM_PATH = os.path.join(ROOT, "examples", "reanchor-artifact", "sbom.cdx.json")
_spec = importlib.util.spec_from_file_location("aegis_verify", os.path.join(ROOT, "tools", "aegis-verify.py"))
V = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(V)


def _raw(sk):
    return sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def _pem(sk):
    return sk.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)


def _fp(sk):
    return hashlib.sha3_256(_raw(sk)).hexdigest()


@pytest.fixture(scope="module")
def world(aegis_home):
    sbom = open(SBOM_PATH, "rb").read()
    vendor, attacker = Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()
    sig = vendor.sign(sbom)
    rec = ra.reanchor_artifact(sbom, "sbom.cdx.json", _pem(vendor), sig, [_fp(vendor)],
                               estate_artifact_id="art:payments-sbom-4.2.0", estate_key_id="key:release-ed25519")
    return {"sbom": sbom, "vendor": vendor, "attacker": attacker, "sig": sig, "rec": rec,
            "pq": {aegis_home["anchor_ml"], aegis_home["anchor_slh"]}, "cl": {_fp(vendor)}}


def _verify(w, rec=None, art=None, pq=None, cl=None, not_after=None):
    return V.verify_reanchor_artifact(rec if rec is not None else w["rec"], art if art is not None else w["sbom"],
                                      w["pq"] if pq is None else pq, w["cl"] if cl is None else cl, not_after)


def _resign(statement):
    """A rogue Aegis signer that skips the classical check but holds the real PQC keys."""
    return ra._sign_statement(statement)


# ---- known good -------------------------------------------------------------------------------

def test_good_record_verifies(world):
    ok, checks = _verify(world)
    assert ok, checks
    st = world["rec"]["statement"]
    assert st["classical"]["signature_b64"] == base64.b64encode(world["sig"]).decode()  # original kept as history
    assert st["estate"] == {"artifact_id": "art:payments-sbom-4.2.0", "key_id": "key:release-ed25519"}
    assert "trust root" in st["trust_root"]["statement"]


def test_good_record_within_cutoff(world):
    assert _verify(world, not_after="2999-01-01T00:00:00+00:00")[0]


def test_event_contract(world):
    ev = ra.tnfl_event(world["rec"])
    assert ev["event_type"] == "aegis.tnfl.edge_closed" and ev["event_version"] == "1" and ev["state"] == "closed"
    assert ev["edge"] == {"key_id": "key:release-ed25519", "artifact_id": "art:payments-sbom-4.2.0"}
    assert ev["record_sha3_256"] == hashlib.sha3_256(ra.canonical_json(world["rec"])).hexdigest()
    assert ev["new_signer"]["ml_dsa_65_key_id"] == world["rec"]["ml_dsa_65"]["key_id"]


# ---- known bad: the four required fixtures ----------------------------------------------------

def test_tampered_artifact_fails(world):
    ok, c = _verify(world, art=world["sbom"].replace(b"3.0.13", b"3.0.14"))
    assert not ok and c["artifact_hash_matches"] is False and c["classical_signature_still_valid"] is False


def test_swapped_old_signature_fails(world):
    rec = copy.deepcopy(world["rec"])
    other = world["vendor"].sign(b"a different release")  # a genuine signature, wrong message
    rec["statement"]["classical"]["signature_b64"] = base64.b64encode(other).decode()
    ok, c = _verify(world, rec=rec)
    assert not ok and c["payload_recomputed_matches"] is False and c["ml_dsa_65_valid"] is False
    assert c["classical_signature_still_valid"] is False


def test_unpinned_pqc_key_fails(world):
    ok, c = _verify(world, pq={"00" * 32})
    assert not ok and c["ml_dsa_65_key_pinned"] is False and c["slh_dsa_key_pinned"] is False


def test_missing_classical_check_fails(world):
    """A record dual-signed WITHOUT the classical check (attacker key, garbage signature) still fails."""
    from aegis.reanchor import _keys
    ml_pk, _, slh_pk, _ = _keys()
    st = ra.build_statement(world["sbom"], "sbom.cdx.json", _raw(world["vendor"]), b"\x00" * 64,
                            ml_pk, slh_pk, "2026-12-01T00:00:00+00:00")
    ok, c = _verify(world, rec=_resign(st))
    assert c["ml_dsa_65_valid"] and c["slh_dsa_valid"]  # the PQC layer alone is fine...
    assert not ok and c["classical_signature_still_valid"] is False  # ...the independent recheck is not


# ---- known bad: extra adversarial cases -------------------------------------------------------

def test_attacker_classical_key_with_valid_signature_fails(world):
    """Forged-from-scratch: attacker signs the artifact with their own key and gets it re-anchored."""
    from aegis.reanchor import _keys
    ml_pk, _, slh_pk, _ = _keys()
    att = world["attacker"]
    st = ra.build_statement(world["sbom"], "sbom.cdx.json", _raw(att), att.sign(world["sbom"]), ml_pk, slh_pk,
                            "2026-12-01T00:00:00+00:00")
    ok, c = _verify(world, rec=_resign(st))
    assert c["classical_signature_still_valid"] is True
    assert not ok and c["classical_key_pinned"] is False


def test_classical_section_absent_fails(world):
    rec = copy.deepcopy(world["rec"]); del rec["statement"]["classical"]
    ok, c = _verify(world, rec=_resign(rec["statement"]))
    assert not ok and c["classical_signature_still_valid"] is False and c["classical_key_pinned"] is False


def test_edited_pqc_fingerprint_in_statement_fails(world):
    rec = copy.deepcopy(world["rec"]); rec["statement"]["trust_root"]["ml_dsa_65_key_id"] = "ab" * 32
    ok, c = _verify(world, rec=rec)
    assert not ok and c["ml_dsa_65_valid"] is False


def test_misleading_trust_root_text_fails(world):
    st = copy.deepcopy(world["rec"]["statement"]); st["trust_root"]["statement"] = "Trust nothing."
    ok, c = _verify(world, rec=_resign(st))
    assert not ok and c["trust_root_statement_matches"] is False


def test_classical_pin_only_via_pqc_trust_does_not_count(world):
    ok, c = _verify(world, pq=world["pq"] | world["cl"], cl=set())
    assert not ok and c["classical_key_pinned"] is False


def test_anchored_after_cutoff_fails(world):
    ok, c = _verify(world, not_after="2020-01-01T00:00:00+00:00")
    assert not ok and c["anchored_not_after_cutoff"] is False


def test_format2_anchor_fed_to_format3_verifier_fails(world):
    a2 = reanchor_v2(world["sbom"], label="sbom")
    ok, c = _verify(world, rec=a2)
    assert not ok


def test_format3_record_fed_to_format2_verifier_fails(world):
    ok, _ = V.verify_anchor(world["rec"], world["sbom"], world["pq"])
    assert not ok


# ---- sign side refusals and CLI ---------------------------------------------------------------

def test_refuses_without_classical_pin(world):
    with pytest.raises(ra.RefuseReanchor, match="no classical key pinned"):
        ra.reanchor_artifact(world["sbom"], "x", _pem(world["vendor"]), world["sig"], [])


def test_refuses_unpinned_attacker_key(world):
    att = world["attacker"]
    with pytest.raises(ra.RefuseReanchor, match="not pinned"):
        ra.reanchor_artifact(world["sbom"], "x", _pem(att), att.sign(world["sbom"]), world["cl"])


def test_refuses_invalid_signature(world):
    with pytest.raises(ra.RefuseReanchor, match="does not verify"):
        ra.reanchor_artifact(world["sbom"] + b" ", "x", _pem(world["vendor"]), world["sig"], world["cl"])


def _files(tmp_path, w, sig=None):
    a, s, k = tmp_path / "sbom.cdx.json", tmp_path / "sbom.cdx.json.sig", tmp_path / "vendor.pub.pem"
    a.write_bytes(w["sbom"]); s.write_bytes(base64.b64encode(sig or w["sig"])); k.write_bytes(_pem(w["vendor"]))
    return a, s, k


def test_cli_end_to_end_and_standalone_verifier(world, tmp_path, capsys):
    a, s, k = _files(tmp_path, world)
    sig_before = s.read_bytes()
    fp = next(iter(world["cl"]))
    assert cli_main(["reanchor-artifact", str(a), "--sig", str(s), "--classical-key", str(k),
                     "--classical-trust", fp, "--estate-key-id", "key:release-ed25519"]) == 0
    assert s.read_bytes() == sig_before  # original signature untouched
    rec_p, ev_p = tmp_path / "sbom.cdx.json.reanchor.json", tmp_path / "sbom.cdx.json.reanchor.tnfl-event.json"
    ev = json.loads(ev_p.read_text())
    assert ev["edge"]["key_id"] == "key:release-ed25519"
    assert ev["record_sha3_256"] == hashlib.sha3_256(ra.canonical_json(json.loads(rec_p.read_text()))).hexdigest()
    pq = [x for p in world["pq"] for x in ("--trust", p)]
    assert V.main(["reanchor-artifact", str(rec_p), str(a), *pq, "--classical-trust", fp]) == 0
    assert V.main(["reanchor-artifact", str(rec_p), str(a), *pq]) == 2  # no classical pin -> usage error
    assert V.main(["reanchor-artifact", str(rec_p), str(a), *pq, "--trust", fp]) == 2  # --trust is not a classical pin
    # never overwrites an existing record
    assert cli_main(["reanchor-artifact", str(a), "--sig", str(s), "--classical-key", str(k), "--classical-trust", fp]) == 1


def test_cli_refusal_writes_nothing(world, tmp_path):
    a, s, k = _files(tmp_path, world, sig=world["attacker"].sign(world["sbom"]))
    before = sorted(p.name for p in tmp_path.iterdir())
    assert cli_main(["reanchor-artifact", str(a), "--sig", str(s), "--classical-key", str(k),
                     "--classical-trust", next(iter(world["cl"]))]) == 1
    assert sorted(p.name for p in tmp_path.iterdir()) == before


@pytest.mark.parametrize("mutate", [
    lambda r: r.update(payload=None),
    lambda r: r["statement"].update(artifact="x"),
    lambda r: r["statement"].update(trust_root=[]),
    lambda r: r["statement"].update(classical=None),
    lambda r: r.update(statement=[1, 2]),
    lambda r: r.update(ml_dsa_65="nope"),
    lambda r: r["statement"].update(anchored_at_utc=12345),
])
def test_type_confused_record_fails_closed(world, mutate):
    rec = copy.deepcopy(world["rec"]); mutate(rec)
    ok, checks = _verify(world, rec=rec, not_after="2999-01-01T00:00:00Z")
    assert ok is False and any(v is False for v in checks.values())
