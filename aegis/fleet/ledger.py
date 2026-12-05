"""Append-only, hash-chained, ML-DSA-65-signed fleet-state ledger: `<fleet-dir>/fleet-state.json` (spec section 7).

Each entry is `{seq, at_utc, actor, kind, data, prev_sha3, signer_fp, public_key_b64, entry_sha3, signature_b64}`.
`entry_sha3` is the SHA3-256 of the canonical JSON of the entry without `entry_sha3` and `signature_b64`; the
ML-DSA-65 signature covers `DOMAIN + entry_sha3`. Two trust classes sign entries: writer keys (the bundle key) sign
the automation kinds, operator keys (passphrase-sealed) sign the operator-only kinds.

Trust sets in force: the `genesis` entry (seq 0) records `writers`, `operators` (sorted) and `ledger_sha3` (the hash
of the manifest's `[ledger]` table) and must be signed by a key in its own `operators`. A `trust_update` entry,
signed by a key in the operators then in force, replaces both sets for every later entry. `verify()` checks the
chain, each signature against the set in force for its kind, and that the current manifest's `[ledger]` table equals
the latest recorded one, so a hand-edited manifest is refused until an existing operator signs a trust update.

Writes take an exclusive `fcntl.flock` on `<fleet-dir>/fleet-state.lock`, verify the whole ledger, then replace the
file atomically. An operator append holds the lock across its passphrase prompt: seq and prev_sha3 are inside the
signed hash, so they cannot be chosen before the lock is held.

Head anchor: a valid prefix of a valid chain is itself valid, so tail truncation (dropping operator facts, or rolling
back a trust_update that revoked a key) would otherwise verify. After every successful verify(), append() and
init_genesis(), the head `{"seq", "entry_sha3"}` is written to `AEGIS_HOME/fleet-anchors/<genesis entry_sha3>.json`
(0600, atomic, only ever moved forward), and verify_chain() refuses a ledger that is shorter than the anchor or that
differs at the anchored seq. A missing anchor is first sight and is accepted. Limits: the anchor is per machine and
per AEGIS_HOME, so someone who can rewrite both the fleet dir and that anchor file can still roll back; a ledger
with a different genesis is a different ledger (its own anchor), which still needs an operator key in its manifest.
"""
import binascii, fcntl, getpass, hashlib, json, math, os, tempfile
from contextlib import contextmanager
from .. import keystore, signing
from ..attest import canonical_json
from . import operator_key
from .manifest import ledger_sha3_of, ledger_table_sha3

OPERATOR_KINDS = frozenset({"genesis", "trust_update", "edge_confirmed", "edge_rejected", "key_collected",
                            "mode_confirmed", "override"})
WRITER_KINDS = frozenset({"edge_suggested", "pr_opened", "pr_merged", "pr_closed", "hold"})
DOMAIN = b"AEGIS-FLEET-LEDGER-v1\n"
LEDGER_FILE = "fleet-state.json"
LOCK_FILE = "fleet-state.lock"
GENESIS_PREV = "0" * 64
CHANNELS = ("cli", "mcp")
ANCHOR_DIR = "fleet-anchors"

_TRUST_KINDS = frozenset({"genesis", "trust_update"})
_STR_FIELDS = ("at_utc", "actor", "kind", "prev_sha3", "signer_fp", "public_key_b64", "entry_sha3", "signature_b64")
_FIELDS = frozenset({"seq", "data", *_STR_FIELDS})


class LedgerError(RuntimeError):
    pass


def actor(channel: str) -> str:
    """The `actor` field: OS user plus `cli` or `mcp`."""
    if channel not in CHANNELS:
        raise ValueError(f"channel must be one of {CHANNELS}")
    return f"{getpass.getuser()}/{channel}"


def _ml():
    from pqcrypto.sign import ml_dsa_65
    return ml_dsa_65


def _sha3(b: bytes) -> str:
    return hashlib.sha3_256(b).hexdigest()


def entry_sha3(entry: dict) -> str:
    return _sha3(canonical_json({k: v for k, v in entry.items() if k not in ("entry_sha3", "signature_b64")}))


def _message(h: str) -> bytes:
    return DOMAIN + h.encode()


def _trust_data(fleet) -> dict:
    return {"writers": sorted(fleet.ledger["writers"]), "operators": sorted(fleet.ledger["operators"]),
            "ledger_sha3": ledger_table_sha3(fleet)}


def _check_trust_data(data: dict, kind: str, where: str) -> dict:
    keys = {"writers", "operators", "ledger_sha3"} | ({"fleet"} if kind == "genesis" else set())
    if set(data) != keys:
        raise LedgerError(f"{where}: {kind} data must have exactly the keys {sorted(keys)}")
    for k in ("writers", "operators"):
        v = data[k]
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v) or v != sorted(set(v)):
            raise LedgerError(f"{where}: {kind} {k} must be a sorted list of distinct fingerprints")
    if not data["operators"]:
        raise LedgerError(f"{where}: {kind} operators must not be empty")
    if kind == "genesis" and not isinstance(data["fleet"], str):
        raise LedgerError(f"{where}: genesis fleet must be a string")
    if data["ledger_sha3"] != ledger_sha3_of(data["writers"], data["operators"]):
        raise LedgerError(f"{where}: ledger_sha3 does not match the recorded writers/operators")
    return data


def _check_shape(e, where: str) -> None:
    if not isinstance(e, dict) or set(e) != _FIELDS:
        raise LedgerError(f"{where}: malformed entry (expected exactly the fields {sorted(_FIELDS)})")
    if type(e["seq"]) is not int or not isinstance(e["data"], dict) \
            or not all(isinstance(e[k], str) for k in _STR_FIELDS):
        raise LedgerError(f"{where}: malformed entry (field types)")


def verify_chain(entries: list) -> dict:
    """Check the chain and every signature against the trust set in force. Returns the final trust state:
    {"fleet", "writers", "operators", "ledger_sha3", "trust_seq"}. Does not look at the manifest."""
    if not entries:
        raise LedgerError("no genesis")
    state, prev = None, GENESIS_PREV
    for i, e in enumerate(entries):
        where = f"seq {i}"
        _check_shape(e, where)
        if e["seq"] != i:
            raise LedgerError(f"{where}: seq is {e['seq']}, expected {i}")
        if e["prev_sha3"] != prev:
            raise LedgerError(f"{where}: prev_sha3 does not link to the previous entry")
        kind = e["kind"]
        if kind not in OPERATOR_KINDS | WRITER_KINDS:
            raise LedgerError(f"{where}: unknown kind {kind!r}")
        if i == 0 and kind != "genesis":
            raise LedgerError(f"{where}: first entry is {kind!r}, not genesis")
        if i > 0 and kind == "genesis":
            raise LedgerError(f"{where}: genesis is only allowed at seq 0")
        if entry_sha3(e) != e["entry_sha3"]:
            raise LedgerError(f"{where}: entry_sha3 does not recompute")
        try:
            pk, sig = keystore.unb64(e["public_key_b64"]), keystore.unb64(e["signature_b64"])
        except (binascii.Error, ValueError):
            raise LedgerError(f"{where}: public_key_b64 or signature_b64 is not base64") from None
        if keystore.fp(pk) != e["signer_fp"]:
            raise LedgerError(f"{where}: signer_fp does not match public_key_b64")
        try:
            _ml().verify(pk, _message(e["entry_sha3"]), sig)
        except Exception:
            raise LedgerError(f"{where}: signature does not verify") from None
        new = _check_trust_data(e["data"], kind, where) if kind in _TRUST_KINDS else None
        if kind in OPERATOR_KINDS:
            allowed, cls = (new if kind == "genesis" else state)["operators"], "an operator"
            if kind == "genesis" and e["signer_fp"] not in allowed:
                raise LedgerError(f"{where}: genesis signer {e['signer_fp']} is not in its own operators")
        else:
            allowed, cls = state["writers"], "a writer"
        if e["signer_fp"] not in allowed:
            set_name = "operators" if kind in OPERATOR_KINDS else "writers"
            raise LedgerError(f"{where}: {kind} is {cls} kind but signer {e['signer_fp']} is not in {set_name}")
        if new is not None:
            state = {"fleet": new["fleet"] if kind == "genesis" else state["fleet"], "writers": new["writers"],
                     "operators": new["operators"], "ledger_sha3": new["ledger_sha3"], "trust_seq": i}
        prev = e["entry_sha3"]
    _check_anchor(entries)
    return state


def _anchor_path(entries: list) -> str:
    # entries[0]["entry_sha3"] has been recomputed by verify_chain, so it is 64 hex characters: a safe file name.
    return os.path.join(keystore.home(), ANCHOR_DIR, f"{entries[0]['entry_sha3']}.json")


def _load_anchor(path: str):
    try:
        with open(path, "rb") as f:
            a = json.loads(f.read())
    except FileNotFoundError:
        return None
    except (json.JSONDecodeError, UnicodeDecodeError):
        a = None
    if not isinstance(a, dict) or set(a) != {"seq", "entry_sha3"} or type(a["seq"]) is not int or a["seq"] < 0 \
            or not isinstance(a["entry_sha3"], str):
        raise LedgerError(f"ledger head anchor is malformed: {path}")
    return a


def _check_anchor(entries: list) -> None:
    a = _load_anchor(_anchor_path(entries))
    if a is not None and (len(entries) <= a["seq"] or entries[a["seq"]]["entry_sha3"] != a["entry_sha3"]):
        raise LedgerError(f"ledger is behind its last-seen head (seq {a['seq']}) — possible truncation or rollback")


def _advance_anchor(entries: list) -> None:
    """Record the verified head. Only moves forward; a concurrent writer that got further wins."""
    path = _anchor_path(entries)
    d = os.path.dirname(path)
    os.makedirs(d, mode=0o700, exist_ok=True)
    with _locked(path[:-len(".json")] + ".lock"):
        a = _load_anchor(path)
        if a is not None and a["seq"] >= len(entries) - 1:
            return
        rec = {"seq": len(entries) - 1, "entry_sha3": entries[-1]["entry_sha3"]}
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".anchor.", suffix=".tmp")  # mkstemp creates 0600
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(canonical_json(rec))
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise


def check_manifest(fleet, state: dict) -> None:
    """The manifest's [ledger] table and name must equal what the ledger's latest genesis/trust_update recorded."""
    seq = state["trust_seq"]
    if ledger_table_sha3(fleet) != state["ledger_sha3"] or \
            sorted(fleet.ledger["writers"]) != state["writers"] or \
            sorted(fleet.ledger["operators"]) != state["operators"]:
        raise LedgerError(f"manifest [ledger] table does not match the latest genesis/trust_update entry (seq {seq});"
                          f" an existing operator must sign `aegis fleet trust update`")
    if fleet.name != state["fleet"]:
        raise LedgerError(f"manifest fleet name {fleet.name!r} does not match genesis fleet {state['fleet']!r}")


def _no_duplicates(pairs):
    d = {}
    for k, v in pairs:
        if k in d:
            raise LedgerError(f"ledger file has a duplicate key {k!r}")
        d[k] = v
    return d


def _finite(s: str) -> float:
    f = float(s)
    if not math.isfinite(f):
        raise LedgerError(f"ledger file has a non-finite number {s}")
    return f


def _no_constant(s: str):
    raise LedgerError(f"ledger file has a non-finite number {s}")


def _read(path: str) -> list:
    try:
        with open(path, "rb") as f:
            raw = f.read()
    except FileNotFoundError:
        return []
    if not raw.strip():
        return []
    try:
        entries = json.loads(raw, object_pairs_hook=_no_duplicates, parse_float=_finite,
                             parse_constant=_no_constant)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise LedgerError(f"ledger file is not valid JSON: {exc}") from None
    if not isinstance(entries, list):
        raise LedgerError("ledger file must hold a JSON list of entries")
    return entries


def _write(path: str, entries: list) -> None:
    d = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(dir=d, prefix=".fleet-state.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(json.dumps(entries, indent=2, sort_keys=True, ensure_ascii=False).encode() + b"\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    dfd = os.open(d, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


@contextmanager
def _locked(lock_path: str):
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        os.close(fd)  # closing the descriptor releases the flock


def _sign_entry(entries: list, kind: str, data: dict, actor: str, state: dict) -> dict:
    """Build and sign the next entry. `state` gives the writers/operators the signer must belong to."""
    if not isinstance(data, dict):
        raise LedgerError("data must be a dict")
    if not isinstance(actor, str) or not actor:
        raise LedgerError("actor must be a non-empty string")
    try:
        text = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError) as exc:
        if "Out of range float" in str(exc):
            raise LedgerError("data has a non-finite number (NaN or Infinity)") from None
        raise LedgerError(f"data is not JSON-serialisable: {exc}") from None
    data = json.loads(text)  # store exactly what is hashed
    operator = kind in OPERATOR_KINDS
    if operator:
        pk = operator_key.public_key()
    else:
        pk, sk = signing.load_keypair()
    signer = keystore.fp(pk)
    allowed = state["operators"] if operator else state["writers"]
    if signer not in allowed:
        raise LedgerError(f"{'operator' if operator else 'writer'} key {signer} is not in the current "
                          f"{'operators' if operator else 'writers'}")
    e = {"seq": len(entries), "at_utc": keystore.now(), "actor": actor, "kind": kind, "data": data,
         "prev_sha3": entries[-1]["entry_sha3"] if entries else GENESIS_PREV,
         "signer_fp": signer, "public_key_b64": keystore.b64(pk)}
    e["entry_sha3"] = entry_sha3(e)
    if operator:
        got_fp, sig_b64 = operator_key.sign(_message(e["entry_sha3"]))
        if got_fp != signer:
            raise LedgerError("operator key changed while signing")
    else:
        try:
            sig_b64 = keystore.b64(_ml().sign(sk, _message(e["entry_sha3"])))
        finally:
            del sk
    e["signature_b64"] = sig_b64
    return e


class Ledger:
    """The ledger of one fleet. `fleet` is the manifest the ledger must agree with (see `trust_update`)."""

    def __init__(self, fleet_dir: str, fleet):
        self.fleet_dir = fleet_dir
        self.fleet = fleet
        self.path = os.path.join(fleet_dir, LEDGER_FILE)
        self.lock_path = os.path.join(fleet_dir, LOCK_FILE)

    def entries(self) -> list:
        return _read(self.path)

    def verify(self) -> None:
        entries = self.entries()
        check_manifest(self.fleet, verify_chain(entries))
        _advance_anchor(entries)

    def append(self, kind: str, data: dict, actor: str, skip_if=None) -> dict | None:
        """Verify, sign with the operator key (operator kinds; one prompt) or the writer key, write atomically.

        An operator append holds the ledger lock while it waits at the passphrase prompt. skip_if: a predicate on the
        verified entries, evaluated under the lock; when it returns True nothing is written and None is returned
        (lets concurrent writers dedupe, e.g. two refreshes recording the same merge)."""
        if kind == "genesis":
            raise LedgerError("genesis is written only by init_genesis()")
        if kind == "trust_update":
            raise LedgerError("trust_update is written only by trust_update()")
        if kind not in OPERATOR_KINDS | WRITER_KINDS:
            raise LedgerError(f"unknown kind {kind!r}")
        return self._append(kind, data, actor, skip_if=skip_if)

    def _append(self, kind: str, data: dict, actor: str, manifest_first: bool = True, skip_if=None) -> dict | None:
        """manifest_first=False (trust_update only) skips the pre-append manifest match, never the chain check."""
        with _locked(self.lock_path):
            entries = _read(self.path)
            state = verify_chain(entries)
            if manifest_first:
                check_manifest(self.fleet, state)
            if skip_if is not None and skip_if(entries):
                return None
            entry = _sign_entry(entries, kind, data, actor, state)
            candidate = entries + [entry]
            check_manifest(self.fleet, verify_chain(candidate))
            _write(self.path, candidate)
            _advance_anchor(candidate)
        return entry


def init_genesis(fleet_dir: str, fleet, actor: str) -> dict:
    """Write the genesis entry (operator-signed, one prompt). Refuses if the ledger file exists."""
    led = Ledger(fleet_dir, fleet)
    data = {"fleet": fleet.name, **_trust_data(fleet)}
    with _locked(led.lock_path):
        if os.path.exists(led.path):
            raise LedgerError(f"ledger already exists: {led.path}")
        signer = operator_key.fingerprint()
        if signer not in data["operators"]:
            raise LedgerError(f"genesis: operator key {signer} is not in its own operators")
        entry = _sign_entry([], "genesis", data, actor, data)
        check_manifest(fleet, verify_chain([entry]))
        _write(led.path, [entry])
        _advance_anchor([entry])
    return entry


def trust_update(fleet_dir: str, new_fleet, actor: str) -> dict:
    """Record new_fleet's [ledger] table as the trust sets in force for later entries.

    The real flow: the operator hand-edits aegis-fleet.toml (every command now refuses: the manifest no longer
    matches), then runs `aegis fleet trust update` with the edited manifest as `new_fleet`. Under the lock this checks
    the chain with verify_chain() only (hash chain, signatures, trust class per entry; NOT the manifest match),
    requires the operator key to be in the operators recorded by the latest genesis/trust_update (a key listed only in
    the new manifest is refused before prompting), signs (one prompt), and appends. Afterwards
    `Ledger(fleet_dir, new_fleet).verify()` passes. A broken chain is never bypassed.
    """
    return Ledger(fleet_dir, new_fleet)._append("trust_update", _trust_data(new_fleet), actor, manifest_first=False)
