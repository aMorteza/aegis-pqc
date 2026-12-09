"""Signed remediation run records (`remediation-run.json`).

A run record lists every work item and its verdict, HOLDs included. Bundles cover SHIPped items only, so before this
a HOLD was evidenced by an unsigned file. The record is now signed under its own domain, distinct from bundles: a
bundle signature never verifies as a run record and a run record never verifies as a bundle."""
from __future__ import annotations

import hashlib
import json

from .attest import canonical_json

RUN_DOMAIN = b"AEGIS-RUN-v1\n"
RUN_LABEL = "AEGIS-RUN-v1 || hex(SHA3-256(canonical_json(run record - signature)))"
KIND = "remediation-run"


def normalize(record: dict) -> dict:
    """The record exactly as it reads back from JSON (tuples become lists, keys become strings), so the digest a
    verifier recomputes from the file is the digest that was signed."""
    return json.loads(json.dumps(record))


def signing_message(body: dict) -> bytes:
    return RUN_DOMAIN + hashlib.sha3_256(canonical_json(body)).hexdigest().encode()


def record_sha3(record: dict) -> str:
    """SHA3-256 of the record without its signature: what escalations cite."""
    body = {k: v for k, v in normalize(record).items() if k != "signature"}
    return hashlib.sha3_256(canonical_json(body)).hexdigest()


def sign(record: dict) -> dict:
    """Return the normalized record with an embedded signature. Never raises and never changes a verdict: a run that
    cannot be signed still records what happened, marked UNSIGNED with a fixed reason (no paths, no error text)."""
    body = {k: v for k, v in normalize(record).items() if k != "signature"}
    try:
        from .signing import sign_message
        sig = sign_message(signing_message(body), RUN_LABEL)
    except Exception as e:
        from .attest import unsigned_reason
        reason, _hint = unsigned_reason(e)
        sig = {"algorithm": "ML-DSA-65 (FIPS 204)", "status": f"UNSIGNED - {reason}"}
    return {**body, "signature": sig}


def verify(record: dict, trusted=None) -> tuple[bool, str]:
    """(ok, message) for a run record read from disk. trusted: signer fingerprints (hex)."""
    from . import keystore
    from .signing import _ml, fingerprint, trusted_from_env
    trusted = [t.lower() for t in (trusted if trusted is not None else trusted_from_env())]
    if not isinstance(record, dict) or record.get("kind") != KIND:
        return False, f"not a run record (kind must be {KIND!r})"
    s = record.get("signature") or {}
    if s.get("status") != "SIGNED":
        return False, "run record is unsigned"
    if s.get("signed_message") != RUN_LABEL:
        return False, "signature is not over the run-record domain"
    if not trusted:
        return False, "no trusted signer pinned (pass --trust <fingerprint> or set AEGIS_TRUSTED_KEYS)"
    try:
        pk = keystore.unb64(s["public_key_b64"])
        fp = fingerprint(pk)
        if fp not in trusted:
            return False, f"signer {fp[:16]}... is not a trusted key"
        body = {k: v for k, v in record.items() if k != "signature"}
        if _ml().verify(pk, signing_message(body), keystore.unb64(s["signature_b64"])) is False:
            raise ValueError("bad signature")
    except Exception as e:
        return False, f"verification failed: {type(e).__name__}"
    return True, f"ML-DSA-65 signature valid over full run record; signer {fp[:16]}... (pinned)"
