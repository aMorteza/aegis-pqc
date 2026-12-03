"""Artifact re-anchor (anchor format 3): close one TNFL edge on a customer artifact.

Input: an artifact (reference type: a CycloneDX SBOM JSON file), its existing
detached Ed25519 signature over the exact artifact bytes, and the classical
public key. The classical key MUST match a fingerprint pinned out of band
(--classical-trust / AEGIS_CLASSICAL_TRUSTED_KEYS); the key shipped next to
the artifact proves nothing on its own.

Flow: verify the classical signature under the pinned key, then dual-sign a
statement with ML-DSA-65 (FIPS 204) + SLH-DSA-SHA2-128f (FIPS 205) that binds
the artifact hash, the classical signature, the classical key fingerprint, the
PQC key fingerprints and the time from which the PQC keys are the trust root.
The original signature file is never modified; a copy is embedded as history.

Residual risk (see docs/ATTESTATION-FORMAT.md, anchor format 3): a signature
forged under a PINNED key (key theft, or after a CRQC) verifies like a real one.
Re-anchoring must happen before that; the verifier's --anchored-not-after
cutoff enforces it, but anchored_at_utc is the signer's own clock. With --tsa URL
the record also carries an RFC 3161 token over the exact payload bytes (unsigned
`rfc3161` field, aegis/rfc3161.py); the verifier then applies the cutoff to the
TSA genTime, under a pinned TSA certificate. The anchor version is unchanged."""
import hashlib
import json
import os

from . import keystore
from .reanchor import _algs, _keys

ANCHOR_VERSION = "3"
DOMAIN = b"AEGIS-REANCHOR-ARTIFACT-3\n"
EVENT_TYPE = "aegis.tnfl.edge_closed"
EVENT_VERSION = "1"
CLASSICAL_ALG = "Ed25519"


class RefuseReanchor(Exception):
    """Raised before anything is signed or written."""


def canonical_json(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def payload(statement):
    return DOMAIN + hashlib.sha3_256(canonical_json(statement)).hexdigest().encode()


def load_ed25519_public(blob: bytes) -> bytes:
    """PEM SubjectPublicKeyInfo, raw 32 bytes, or base64 of raw 32 bytes -> raw 32 bytes."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    if b"-----BEGIN" in blob:
        k = serialization.load_pem_public_key(blob)
        if not isinstance(k, Ed25519PublicKey):
            raise RefuseReanchor("classical key is not Ed25519")
        return k.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    raw = blob if len(blob) == 32 else keystore.unb64(blob.strip())
    if len(raw) != 32:
        raise RefuseReanchor("classical key is not a 32-byte Ed25519 public key")
    return raw


def load_signature(blob: bytes) -> bytes:
    """Raw 64 bytes or base64 text."""
    sig = blob if len(blob) == 64 else keystore.unb64(blob.strip())
    if len(sig) != 64:
        raise RefuseReanchor("classical signature is not a 64-byte Ed25519 signature")
    return sig


def ed25519_valid(pk: bytes, sig: bytes, msg: bytes) -> bool:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    try:
        Ed25519PublicKey.from_public_bytes(pk).verify(sig, msg)
        return True
    except (InvalidSignature, ValueError):
        return False


def classical_trusted_from_env():
    return [t.strip().lower() for t in os.environ.get("AEGIS_CLASSICAL_TRUSTED_KEYS", "").split(",") if t.strip()]


def build_statement(artifact: bytes, name: str, classical_pk: bytes, classical_sig: bytes, ml_pk, slh_pk, ts,
                    estate_artifact_id=None, estate_key_id=None, media_type="application/vnd.cyclonedx+json"):
    ml_id, slh_id = keystore.fp(ml_pk), keystore.fp(slh_pk)
    return {
        "anchor_version": ANCHOR_VERSION,
        "artifact": {"name": name, "media_type": media_type, "bytes": len(artifact),
                     "sha3_256": hashlib.sha3_256(artifact).hexdigest(),
                     "sha256": hashlib.sha256(artifact).hexdigest()},
        "classical": {"algorithm": CLASSICAL_ALG, "signed_message": "exact artifact bytes",
                      "public_key_b64": keystore.b64(classical_pk), "key_fingerprint_sha3_256": keystore.fp(classical_pk),
                      "signature_b64": keystore.b64(classical_sig),
                      "signature_sha3_256": hashlib.sha3_256(classical_sig).hexdigest()},
        "trust_root": {"ml_dsa_65_key_id": ml_id, "slh_dsa_sha2_128f_key_id": slh_id, "from_utc": ts,
                       "statement": (f"From {ts}, the ML-DSA-65 key {ml_id} and the SLH-DSA-SHA2-128f key {slh_id} are the "
                                     f"trust root for this artifact. The {CLASSICAL_ALG} signature by key "
                                     f"{keystore.fp(classical_pk)} verified under a pinned key at that time and is kept "
                                     "as history; after this time it must not be accepted on its own.")},
        "estate": {"artifact_id": estate_artifact_id, "key_id": estate_key_id},
        "anchored_at_utc": ts,
        "timestamp_source": "self-asserted signer clock (not an RFC 3161 token)",
    }


def _sign_statement(statement):
    """Internal: dual-sign a statement. Performs NO classical check; callers must."""
    ml, slh = _algs()
    ml_pk, ml_sk, slh_pk, slh_sk = _keys()
    msg = payload(statement)
    return {"anchor_version": ANCHOR_VERSION, "statement": statement, "payload": msg.decode(),
            "ml_dsa_65": {"standard": "FIPS 204", "key_id": keystore.fp(ml_pk), "public_key_b64": keystore.b64(ml_pk),
                          "signature_b64": keystore.b64(ml.sign(ml_sk, msg))},
            "slh_dsa_sha2_128f": {"standard": "FIPS 205", "key_id": keystore.fp(slh_pk),
                                  "public_key_b64": keystore.b64(slh_pk),
                                  "signature_b64": keystore.b64(slh.sign(slh_sk, msg))}}


def reanchor_artifact(artifact: bytes, name: str, classical_pk_blob: bytes, sig_blob: bytes, classical_trusted,
                      estate_artifact_id=None, estate_key_id=None, tsa_url=None, tsa_transport=None):
    """Verify the classical signature under a pinned key, then dual-sign. Raises RefuseReanchor.
    With tsa_url, adds an RFC 3161 token over the payload (raises rfc3161.TimestampError on failure)."""
    pins = {t.lower() for t in classical_trusted or ()}
    if not pins:
        raise RefuseReanchor("no classical key pinned: pass --classical-trust <fp> or set AEGIS_CLASSICAL_TRUSTED_KEYS")
    pk = load_ed25519_public(classical_pk_blob)
    if keystore.fp(pk) not in pins:
        raise RefuseReanchor(f"classical key {keystore.fp(pk)} is not pinned; refusing to launder an unpinned signer")
    sig = load_signature(sig_blob)
    if not ed25519_valid(pk, sig, artifact):
        raise RefuseReanchor("classical Ed25519 signature does not verify over the artifact bytes")
    ml_pk, _, slh_pk, _ = _keys()
    st = build_statement(artifact, name, pk, sig, ml_pk, slh_pk, keystore.now(), estate_artifact_id, estate_key_id)
    rec = _sign_statement(st)
    if tsa_url:
        from . import rfc3161
        rec["rfc3161"] = rfc3161.timestamp(rec["payload"].encode(), tsa_url, tsa_transport)
    return rec


def tnfl_event(record):
    """Machine-readable hint for the topology scorer. Unsigned: consumers verify the record first."""
    st = record["statement"]
    return {"event_type": EVENT_TYPE, "event_version": EVENT_VERSION,
            "edge": {"key_id": st["estate"]["key_id"] or st["classical"]["key_fingerprint_sha3_256"],
                     "artifact_id": st["estate"]["artifact_id"] or st["artifact"]["sha3_256"]},
            "classical_key_fingerprint_sha3_256": st["classical"]["key_fingerprint_sha3_256"],
            "artifact_sha3_256": st["artifact"]["sha3_256"],
            "state": "closed",
            "closed_at_utc": st["trust_root"]["from_utc"],
            "new_signer": {"ml_dsa_65_key_id": st["trust_root"]["ml_dsa_65_key_id"],
                           "slh_dsa_sha2_128f_key_id": st["trust_root"]["slh_dsa_sha2_128f_key_id"]},
            "record_sha3_256": hashlib.sha3_256(canonical_json(record)).hexdigest(),
            "requires": "verify the record with aegis-verify.py reanchor-artifact under pinned keys before applying"}


USAGE = ("Usage: python -m aegis reanchor-artifact <artifact> --sig <sig-file> --classical-key <pub-file> "
         "--classical-trust <fp> [--classical-trust <fp>...] [--estate-artifact-id ID] [--estate-key-id ID] [--tsa URL] [--out record.json]\n"
         "Writes <out> (default <artifact>.reanchor.json) and <out minus .json>.tnfl-event.json. "
         "Never modifies the artifact or its signature file.")


def cli_main(argv):
    import argparse
    ap = argparse.ArgumentParser(prog="aegis reanchor-artifact", usage=USAGE)
    ap.add_argument("artifact")
    ap.add_argument("--sig", required=True)
    ap.add_argument("--classical-key", required=True)
    ap.add_argument("--classical-trust", action="append", default=[])
    ap.add_argument("--estate-artifact-id")
    ap.add_argument("--estate-key-id")
    ap.add_argument("--tsa", metavar="URL", help="RFC 3161 Time-Stamping Authority to timestamp the payload")
    ap.add_argument("--out")
    try:
        a = ap.parse_args(argv)
    except SystemExit:
        return 2
    with open(a.artifact, "rb") as f: artifact = f.read()
    with open(a.sig, "rb") as f: sig = f.read()
    with open(a.classical_key, "rb") as f: pk = f.read()
    from .rfc3161 import TimestampError, describe
    try:
        rec = reanchor_artifact(artifact, os.path.basename(a.artifact), pk, sig,
                                a.classical_trust or classical_trusted_from_env(), a.estate_artifact_id, a.estate_key_id,
                                tsa_url=a.tsa)
    except (RefuseReanchor, keystore.KeyMissing, TimestampError) as e:
        print(f"REFUSED: {e}"); return 1
    out = a.out or a.artifact + ".reanchor.json"
    ev_out = (out[:-5] if out.endswith(".json") else out) + ".tnfl-event.json"
    if any(os.path.exists(p) for p in (out, ev_out)):
        print(f"REFUSED: {out} or {ev_out} already exists; records are never overwritten"); return 1
    for p, obj in ((out, rec), (ev_out, tnfl_event(rec))):
        fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)  # never overwrite an earlier record
        with os.fdopen(fd, "w") as f: json.dump(obj, f, indent=2)
    st = rec["statement"]
    print(f"Re-anchored {a.artifact}: {CLASSICAL_ALG} signature by pinned key {st['classical']['key_fingerprint_sha3_256'][:16]}... verified")
    print(f"  trust root from {st['trust_root']['from_utc']}: ML-DSA-65 {rec['ml_dsa_65']['key_id'][:16]}... + SLH-DSA {rec['slh_dsa_sha2_128f']['key_id'][:16]}...")
    if "rfc3161" in rec:
        print(f"  {describe(rec['rfc3161'])}")
    print(f"  record: {out}\n  TNFL event: {ev_out}")
    return 0
