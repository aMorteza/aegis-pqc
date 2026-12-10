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
differs at the anchored seq. A missing anchor is first sight for that genesis and is accepted.

Genesis pin: the anchor is keyed on the genesis, so a whole replacement ledger (a raw ML-DSA key added to [ledger]
next to the real operator, fleet-state.json deleted, a new genesis signed by the raw key) would be first sight.
The first time a ledger is verified or created on this machine, `AEGIS_HOME/fleet-pins/<sha3(fleet name, NUL,
realpath(fleet dir))>.json` records `{"fleet", "fleet_dir", "fleet_path", "genesis_sha3", "operators",
"operator_keys"}` (the genesis operators, and the public key of each one that signed a verified entry), 0600 and
atomic. Pins are looked
up by directory, not by file name, so renaming the fleet does not dodge them: by the resolved path AND by the path
as named (`fleet_path`, no symlink resolution), so pointing the named path (or an ancestor) somewhere else by a
symlink still finds the pin. The ledger and lock files must never be symlinks, and a fleet directory that is itself a
symlink must resolve to the target recorded in its pin. Every verify and every append
refuses a ledger whose genesis differs from the pin, and a missing or empty ledger for a pinned fleet directory.
`init_genesis()` may rebuild a deleted ledger but never moves a pin: only `repin()` does, after an operator key
listed in the PINNED operators signs `AEGIS-FLEET-REPIN-v1 || genesis_sha3`, verified with that operator's public
key (a fingerprint is the SHA3-256 of the key, so a local operator public key whose fingerprint is pinned is the
pinned key).

Limits: the anchor and the pin are per machine and per AEGIS_HOME, so someone who can rewrite the fleet dir AND both
AEGIS_HOME files can still roll back or replace the ledger, and a machine (or AEGIS_HOME) that has never seen the
ledger trusts it on first sight. Moving the fleet directory is first sight for the new path. verify() takes the
fleet lock too, so a reader waits while an operator append sits at its passphrase prompt.
"""
import binascii, fcntl, getpass, hashlib, json, math, os, tempfile
from contextlib import contextmanager
from .. import keystore, signing
from ..attest import canonical_json
from . import operator_key
from .manifest import graph_sha3, ledger_sha3_of, ledger_table_sha3
from .state import OPERATOR_KINDS  # the one definition (state.py stays import-free)

WRITER_KINDS = frozenset({"edge_suggested", "pr_opened", "pr_merged", "pr_closed", "hold", "claim", "item_result",
                          "code_shipped"})
DOMAIN = b"AEGIS-FLEET-LEDGER-v1\n"
LEDGER_FILE = "fleet-state.json"
LOCK_FILE = "fleet-state.lock"
GENESIS_PREV = "0" * 64
CHANNELS = ("cli", "mcp")
ANCHOR_DIR = "fleet-anchors"
PIN_DIR = "fleet-pins"
REPIN_DOMAIN = b"AEGIS-FLEET-REPIN-v1"
_PIN_KEYS = frozenset({"fleet", "fleet_dir", "fleet_path", "genesis_sha3", "operators", "operator_keys"})
_REPLACED = ("ledger genesis differs from the one pinned on this machine — possible replacement; "
             "see `aegis fleet repin`")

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
    if set(data) - {"graph_sha3"} != keys:  # graph_sha3: optional, so entries written before it existed still verify
        raise LedgerError(f"{where}: {kind} data must have exactly the keys {sorted(keys)} (and graph_sha3)")
    if "graph_sha3" in data and (not isinstance(data["graph_sha3"], str) or len(data["graph_sha3"]) != 64):
        raise LedgerError(f"{where}: {kind} graph_sha3 must be a SHA3-256 hex string")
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


def _atomic_write(path: str, data: bytes, prefix: str) -> None:
    """Write `data` to `path` atomically, mode 0600 (mkstemp creates 0600)."""
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=prefix, suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def _advance_anchor(entries: list) -> None:
    """Record the verified head. Only moves forward; a concurrent writer that got further wins."""
    path = _anchor_path(entries)
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    with _locked(path[:-len(".json")] + ".lock"):
        a = _load_anchor(path)
        if a is not None and a["seq"] >= len(entries) - 1:
            return
        _atomic_write(path, canonical_json({"seq": len(entries) - 1, "entry_sha3": entries[-1]["entry_sha3"]}),
                      ".anchor.")


# ---------------------------------------------------------------- genesis pin

def _pin_dir() -> str:
    return os.path.join(keystore.home(), PIN_DIR)


def _pin_path(fleet_name: str, real_dir: str) -> str:
    return os.path.join(_pin_dir(), _sha3(fleet_name.encode() + b"\0" + real_dir.encode()) + ".json")


def _load_pin(path: str):
    try:
        with open(path, "rb") as f:
            p = json.loads(f.read())
    except FileNotFoundError:
        return None
    except (json.JSONDecodeError, UnicodeDecodeError):
        p = None
    good = (isinstance(p, dict) and set(p) == _PIN_KEYS
            and all(isinstance(p[k], str) for k in ("fleet", "fleet_dir", "fleet_path", "genesis_sha3"))
            and isinstance(p["operators"], list) and all(isinstance(x, str) for x in p["operators"])
            and isinstance(p["operator_keys"], dict) and all(isinstance(v, str) for v in p["operator_keys"].values()))
    if not good:
        raise LedgerError(f"fleet genesis pin is malformed: {path}")
    return p


def _pins_for(fleet_dir: str) -> list:
    """[(path, pin)] of every pin recorded for this fleet directory, whatever fleet name it carries: matched by its
    resolved path (`fleet_dir`) OR by the path as named, without resolving symlinks (`fleet_path`), so swapping a
    symlink (the fleet dir or an ancestor) to point elsewhere still finds the pin."""
    real, named = os.path.realpath(fleet_dir), os.path.abspath(fleet_dir)
    try:
        names = sorted(os.listdir(_pin_dir()))
    except FileNotFoundError:
        return []
    out = []
    for n in names:
        if n.endswith(".json") and not n.startswith("."):
            path = os.path.join(_pin_dir(), n)
            p = _load_pin(path)
            if p is not None and (p["fleet_dir"] == real or p["fleet_path"] == named):
                out.append((path, p))
    return out


def _no_symlinked_files(fleet_dir: str) -> None:
    for name in (LEDGER_FILE, LOCK_FILE):
        if os.path.islink(os.path.join(fleet_dir, name)):
            raise LedgerError(f"{name} in the fleet directory is a symlink; refused")


def _same_mapping(fleet_dir: str, pin: dict) -> bool:
    return pin["fleet_path"] == os.path.abspath(fleet_dir) and pin["fleet_dir"] == os.path.realpath(fleet_dir)


def _check_fleet_path(fleet_dir: str, pins: list) -> None:
    """No symlink at or below the named fleet directory except one the pin recorded: the ledger and lock files are
    never symlinks, and a fleet directory that is a symlink must resolve to the target pinned for it."""
    _no_symlinked_files(fleet_dir)
    if os.path.islink(os.path.abspath(fleet_dir)) and pins and not any(_same_mapping(fleet_dir, p) for _, p in pins):
        raise LedgerError("fleet directory is a symlink whose target is not the one pinned on this machine — "
                          "possible replacement; see `aegis fleet repin`")


def _check_pin(fleet_dir: str, entries: list) -> None:
    pins = _pins_for(fleet_dir)
    _check_fleet_path(fleet_dir, pins)
    if not pins:
        return
    if not entries:
        raise LedgerError("ledger is missing or empty but this fleet directory has a pinned genesis on this machine"
                          " — possible replacement or deletion; restore it, or re-create it with `aegis fleet init`"
                          " and run `aegis fleet repin`")
    if not any(p["genesis_sha3"] == entries[0]["entry_sha3"] for _, p in pins):
        raise LedgerError(_REPLACED)


def pin_matches(fleet_dir: str, entries: list) -> bool:
    """True when this fleet directory is unpinned on this machine, or pinned to entries' genesis."""
    try:
        _check_pin(fleet_dir, entries)
    except LedgerError:
        return False
    return True


def _verify_pinned(fleet_dir: str, entries: list) -> dict:
    """verify_chain() plus the genesis pin. A broken chain reports its own error first."""
    if not entries:
        _check_pin(fleet_dir, entries)
    state = verify_chain(entries)
    _check_pin(fleet_dir, entries)
    return state


def _pin_record(fleet_dir: str, entries: list) -> dict:
    g = entries[0]
    ops = list(g["data"]["operators"])
    keys = {e["signer_fp"]: e["public_key_b64"] for e in entries if e["signer_fp"] in ops}
    return {"fleet": g["data"]["fleet"], "fleet_dir": os.path.realpath(fleet_dir),
            "fleet_path": os.path.abspath(fleet_dir), "genesis_sha3": g["entry_sha3"], "operators": ops,
            "operator_keys": dict(sorted(keys.items()))}


def _write_pin(fleet_dir: str, entries: list, replace: bool = False) -> None:
    """Pin entries' verified genesis for this fleet directory: on first sight only, or (replace: repin) in place of
    every pin recorded for it."""
    if not replace and _pins_for(fleet_dir):
        return
    rec = _pin_record(fleet_dir, entries)
    os.makedirs(_pin_dir(), mode=0o700, exist_ok=True)
    with _locked(os.path.join(_pin_dir(), ".pins.lock")):
        pins = _pins_for(fleet_dir)
        if pins and not replace:
            _check_pin(fleet_dir, entries)  # another process pinned meanwhile: it must be this genesis
            return
        path = _pin_path(rec["fleet"], rec["fleet_dir"])
        _atomic_write(path, canonical_json(rec), ".pin.")
        for old, _ in pins:
            if old != path:
                os.unlink(old)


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

    def verify(self) -> tuple[list, dict]:
        """Chain, signatures, head anchor, genesis pin, and (unless `fleet` is None) the manifest match. On success
        pins the genesis on first sight and advances the anchor. Returns (entries, final trust state).

        Holds the fleet lock, so a concurrent append is never seen half-way (its anchor ahead of the file read here
        would look like a rollback). Without a fleet directory there is no lock file and nothing to race with."""
        if not os.path.isdir(self.fleet_dir):
            return self._verify()
        with _locked(self.lock_path):
            return self._verify()

    def _verify(self) -> tuple[list, dict]:
        entries = self.entries()
        state = _verify_pinned(self.fleet_dir, entries)
        if self.fleet is not None:
            check_manifest(self.fleet, state)
        _write_pin(self.fleet_dir, entries)
        _advance_anchor(entries)
        return entries, state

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
        """manifest_first=False (trust_update only) skips the pre-append manifest match, never the chain check.
        An operator entry records the manifest graph it was signed against (data["graph_sha3"], state.py)."""
        if kind in OPERATOR_KINDS and isinstance(data, dict):
            data = {**data, "graph_sha3": graph_sha3(self.fleet)}
        with _locked(self.lock_path):
            entries = _read(self.path)
            state = _verify_pinned(self.fleet_dir, entries)
            if manifest_first:
                check_manifest(self.fleet, state)
            if skip_if is not None and skip_if(entries):
                return None
            entry = _sign_entry(entries, kind, data, actor, state)
            candidate = entries + [entry]
            check_manifest(self.fleet, verify_chain(candidate))
            _write(self.path, candidate)
            _write_pin(self.fleet_dir, candidate)
            _advance_anchor(candidate)
        return entry


def init_genesis(fleet_dir: str, fleet, actor: str) -> dict:
    """Write the genesis entry (operator-signed, one prompt). Refuses if the ledger file exists. Pins it on first
    sight; an existing pin for this fleet directory is left alone (a rebuilt ledger is refused until `repin()`)."""
    led = Ledger(fleet_dir, fleet)
    data = {"fleet": fleet.name, **_trust_data(fleet), "graph_sha3": graph_sha3(fleet)}
    _no_symlinked_files(fleet_dir)
    with _locked(led.lock_path):
        if os.path.lexists(led.path):
            raise LedgerError(f"ledger already exists: {led.path}")
        signer = operator_key.fingerprint()
        if signer not in data["operators"]:
            raise LedgerError(f"genesis: operator key {signer} is not in its own operators")
        entry = _sign_entry([], "genesis", data, actor, data)
        check_manifest(fleet, verify_chain([entry]))
        _write(led.path, [entry])
        _write_pin(fleet_dir, [entry])
        _advance_anchor([entry])
    return entry


def repin(fleet_dir: str, fleet) -> dict:
    """Pin this machine to the fleet directory's current ledger (after a legitimate rebuild).

    Under the ledger lock: the chain and the manifest must verify (not the pin). If the directory is unpinned or
    already pinned to this genesis, the pin is (re)written without a prompt. Otherwise the local operator key must be
    one of the PINNED operators (refused before prompting); it signs `REPIN_DOMAIN + genesis_sha3` (one prompt) and
    the signature must verify with the pinned operator's public key. Nothing is written to the ledger.
    Returns {"genesis_sha3", "repinned": bool, "signer_fp": fp | None}."""
    led = Ledger(fleet_dir, fleet)
    with _locked(led.lock_path):
        _no_symlinked_files(fleet_dir)
        entries = _read(led.path)
        check_manifest(fleet, verify_chain(entries))
        g = entries[0]["entry_sha3"]
        pins = _pins_for(fleet_dir)
        # nothing to move: unpinned (first sight), or pinned to this genesis through this same path mapping
        if not pins or any(p["genesis_sha3"] == g and _same_mapping(fleet_dir, p) for _, p in pins):
            _write_pin(fleet_dir, entries)
            _advance_anchor(entries)
            return {"genesis_sha3": g, "repinned": False, "signer_fp": None}
        pinned_ops = {fp for _, p in pins for fp in p["operators"]}
        keyring = {fp: k for _, p in pins for fp, k in p["operator_keys"].items()}
        local = operator_key.public_key()
        signer = keystore.fp(local)
        if signer not in pinned_ops:
            raise LedgerError(f"operator key {signer} is not among the operators pinned for this fleet directory on "
                              f"this machine; repin refused")
        try:
            pinned_pk = keystore.unb64(keyring[signer]) if signer in keyring else local
        except (binascii.Error, ValueError):
            raise LedgerError("fleet genesis pin has a malformed operator key") from None
        if keystore.fp(pinned_pk) != signer:
            raise LedgerError("fleet genesis pin has an operator key that does not match its fingerprint")
        msg = REPIN_DOMAIN + g.encode()
        got_fp, sig_b64 = operator_key.sign(msg)
        if got_fp != signer:
            raise LedgerError("operator key changed while signing")
        try:
            _ml().verify(pinned_pk, msg, keystore.unb64(sig_b64))
        except Exception:
            raise LedgerError("repin signature does not verify with the pinned operator key") from None
        _write_pin(fleet_dir, entries, replace=True)
        _advance_anchor(entries)
    return {"genesis_sha3": g, "repinned": True, "signer_fp": signer}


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
