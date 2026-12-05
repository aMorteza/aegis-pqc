"""Suggested trust edges (fleet planner design, section 2). Evidence for a human, never an edge by itself.

`suggest` scans only files git tracks (no symlinks, nothing over 1 MB, no binaries) and returns, in (verifier,
signer) order, `{verifier, signer, evidence: [{kind, file, line}]}` for pairs that are not already an edge or
rejected. Each service is scanned under its own `path` in its checkout (deepest matching service path owns a file).
"""
import base64
import binascii
import json
import os
import re
import subprocess

MAX_BYTES = 1_000_000
_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
_BEGIN = "-----BEGIN PUBLIC KEY-----"
_END = "-----END PUBLIC KEY-----"
_PEM_WINDOW = 4096
_MIN_LEN = 4
_Q = r"""["']"""
# Issued: `"iss": "x"`, `iss="x"`, `kid: 'x'`, `iss = "x"`.
_ISSUED = re.compile(rf"""{_Q}?\b(?:iss|kid){_Q}?\s*[:=]\s*{_Q}([^"'\n]{{{_MIN_LEN},}}){_Q}""")
# Checked, value on the right: `claims["iss"] == "x"`, `iss = "x"`, `.get("kid") != "x"`, `issuer="x"`, `audience="x"`.
_CHECKED_R = re.compile(
    rf"""(?:{_Q}?\b(?:iss|kid){_Q}?\s*[\])]*\s*(?:===?|!==?|=|:)|\b(?:issuers?|audiences?)\s*=)\s*"""
    rf"""{_Q}([^"'\n]{{{_MIN_LEN},}}){_Q}""")
# Checked, value on the left: `"x" == claims["iss"]`.
_CHECKED_L = re.compile(
    rf"""{_Q}([^"'\n]{{{_MIN_LEN},}}){_Q}\s*(?:===?|!==?)\s*[\w.\[\]()"']*?\b(?:iss|kid)\b""")


class DiscoverError(RuntimeError):
    """A checkout could not be listed (a failed scan must not look like a clean one)."""


def _tracked_texts(root):
    """Yield (relative path, text) for each tracked, regular, small, non-binary file; raise DiscoverError if git fails."""
    try:
        out = subprocess.run(["git", "-C", root, "ls-files", "-z"], capture_output=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError) as e:
        raise DiscoverError(f"git ls-files failed in {root}: {e}") from e
    for rel in sorted(p for p in out.decode("utf-8", "replace").split("\0") if p):
        path = os.path.join(root, rel)
        try:
            if os.path.islink(path) or not os.path.isfile(path) or os.path.getsize(path) > MAX_BYTES:
                continue
            with open(path, "rb") as f:
                data = f.read(MAX_BYTES + 1)
        except OSError:
            continue
        if len(data) > MAX_BYTES or b"\0" in data[:8192]:
            continue
        yield rel, data.decode("utf-8", "replace")


def _line(text, pos):
    return text.count("\n", 0, pos) + 1


def _key_patterns(hex_key):
    raw = bytes.fromhex(hex_key)
    pats = [re.compile(r"(?<![0-9a-f])" + hex_key + r"(?![0-9a-f])", re.I)]
    seen = set()
    for enc in (base64.b64encode, base64.urlsafe_b64encode):
        padded = enc(raw).decode()
        for s in (padded, padded.rstrip("=")):
            if s not in seen:
                seen.add(s)
                pats.append(re.compile(r"(?<![A-Za-z0-9+/_-])" + re.escape(s) + r"(?![A-Za-z0-9+/_-])"))
    return pats


def _pem_blocks(text):
    """Yield (offset of BEGIN, body) for each BEGIN..END within a bounded window; linear in len(text)."""
    pos = text.find(_BEGIN)
    end = -1
    while pos != -1:
        body_start = pos + len(_BEGIN)
        if end < body_start:
            end = text.find(_END, body_start)
            if end == -1:
                return
        if end - body_start <= _PEM_WINDOW:
            yield pos, text[body_start:end]
        pos = text.find(_BEGIN, body_start)


def _pem_hits(text, raw):
    for start, body in _pem_blocks(text):
        body = re.sub(r"\\[nr]|\s", "", body).strip("\"'+,")
        body = re.sub(r"[\"'+,]", "", body)
        try:
            der = base64.b64decode(body + "=" * (-len(body) % 4), validate=True)
        except (binascii.Error, ValueError):
            continue
        if der == _SPKI_PREFIX + raw:
            yield _line(text, start)


def _json_maps_key(text, keys):
    try:
        doc = json.loads(text)
    except ValueError:
        return False
    return isinstance(doc, dict) and any(isinstance(k, str) and k.lower() in keys for k in doc)


def _key_evidence(files, signer_keys):
    ev = []
    keyset = set(signer_keys)
    pats = [p for k in signer_keys for p in _key_patterns(k)]
    hex_pats = [_key_patterns(k)[0] for k in signer_keys]
    for rel, text in files:
        if rel.lower().endswith(".json") and _json_maps_key(text, keyset):
            for p in hex_pats:
                for m in p.finditer(text):
                    ev.append({"kind": "peer_keys_file", "file": rel, "line": _line(text, m.start())})
            continue
        for p in pats:
            for m in p.finditer(text):
                ev.append({"kind": "ed25519_key_literal", "file": rel, "line": _line(text, m.start())})
        for k in signer_keys:
            for ln in _pem_hits(text, bytes.fromhex(k)):
                ev.append({"kind": "ed25519_key_literal", "file": rel, "line": ln})
    return ev


def _issued_values(files):
    return {m.group(1) for _, text in files for m in _ISSUED.finditer(text)}


def _jwt_evidence(files, issued):
    ev = []
    for rel, text in files:
        for rx in (_CHECKED_R, _CHECKED_L):
            for m in rx.finditer(text):
                if m.group(1) in issued:
                    ev.append({"kind": "jwt_iss_kid", "file": rel, "line": _line(text, m.start(1))})
    return ev


def _dedupe(ev):
    uniq = {(e["kind"], e["file"], e["line"]) for e in ev}
    return [{"kind": k, "file": f, "line": n} for k, f, n in sorted(uniq)]


def _prefix(service):
    p = os.path.normpath(service.path or ".")
    return "" if p == "." else p.replace(os.sep, "/") + "/"


def suggest(fleet, checkouts, state):
    """Evidence-backed edges missing from the manifest and ledger; none that are declared, confirmed or rejected.

    Each service is scanned only under its own `path` within its checkout. A file belongs to the deepest service path
    containing it among the services sharing that checkout; a signer's own files are never flagged against a sibling
    verifier."""
    known = set(state.edges) | set(state.rejected)
    root_of = {sid: os.path.realpath(p) for sid, p in checkouts.items() if p}
    by_root = {}
    for sid in fleet.services:
        if sid in root_of:
            by_root.setdefault(root_of[sid], []).append(sid)
    repo_texts = {}

    def owners(sid, rel):
        """Services at the deepest path containing `rel` among those sharing sid's checkout."""
        hits = [(len(_prefix(fleet.services[o])), o) for o in by_root[root_of[sid]]
                if rel.startswith(_prefix(fleet.services[o]))]
        top = max((d for d, _ in hits), default=-1)
        return {o for d, o in hits if d == top}

    owned = {}

    def files(sid):
        if sid not in owned:
            if sid not in root_of:
                owned[sid] = []
            else:
                if root_of[sid] not in repo_texts:
                    try:
                        repo_texts[root_of[sid]] = list(_tracked_texts(checkouts[sid]))
                    except DiscoverError as e:
                        raise DiscoverError(f"service {sid!r}: {e}") from e
                owned[sid] = [(r, t) for r, t in repo_texts[root_of[sid]] if sid in owners(sid, r)]
        return owned[sid]

    out = []
    verifiers = sorted(s for s, v in fleet.services.items() if "verifier" in v.roles)
    signers = sorted(s for s, v in fleet.services.items() if "signer" in v.roles)
    for v in verifiers:
        if v not in root_of:
            continue
        for s in signers:
            if v == s or (v, s) in known:
                continue
            signer_files = {r for r, _ in files(s)} if root_of.get(s) == root_of[v] else set()
            vfiles = [(r, t) for r, t in files(v) if r not in signer_files]
            ev = _key_evidence(vfiles, fleet.services[s].signer_ed25519_public_keys)
            issued = _issued_values(files(s))
            if issued:
                ev += _jwt_evidence(vfiles, issued)
            if ev:
                out.append({"verifier": v, "signer": s, "evidence": _dedupe(ev)})
    return out


EVIDENCE_MAX_ITEMS, EVIDENCE_MAX_CHARS = 20, 200


def _capped_evidence(evidence):
    """At most EVIDENCE_MAX_ITEMS items, each string field cut to EVIDENCE_MAX_CHARS (a file name can be long), so a
    repository cannot bloat the signed ledger."""
    out = []
    for e in list(evidence)[:EVIDENCE_MAX_ITEMS]:
        if isinstance(e, dict):
            out.append({str(k)[:EVIDENCE_MAX_CHARS]: v[:EVIDENCE_MAX_CHARS] if isinstance(v, str) else v
                        for k, v in e.items()})
        else:
            out.append(str(e)[:EVIDENCE_MAX_CHARS])
    return out


def record(ledger, suggestions, actor):
    """Append an `edge_suggested` entry per suggestion not already open; return the entries written. Evidence is
    capped (_capped_evidence) before it is written."""
    from .state import state_from_ledger
    st = state_from_ledger(ledger.entries(), ledger.fleet)
    written = []
    for s in suggestions:
        edge = (s["verifier"], s["signer"])
        if edge in st.suggested_open or edge in st.edges or edge in st.rejected:
            continue
        written.append(ledger.append("edge_suggested", {"verifier": edge[0], "signer": edge[1],
                                                        "evidence": _capped_evidence(s["evidence"])}, actor))
        st.suggested_open.add(edge)
    return written
