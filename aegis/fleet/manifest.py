"""Strict loader for aegis-fleet.toml (fleet planner design, section 1)."""
import hashlib
import re
import tomllib
from dataclasses import dataclass

from ..attest import canonical_json

_HEX64 = re.compile(r"[0-9a-f]{64}")
_DURATION = re.compile(r"([0-9]+)([smhd])")
_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}
_ROLES = {"signer", "verifier"}
_EXTERNAL = ("none", "unknown", "known")
from ..inference.adapters.openai_compat import PROVIDER_PRESETS

# mirrors the `aegis remediate` provider options (aegis/cli.py _provider_args)
_PROVIDERS = ("anthropic", "bedrock", "vertex", "foundry", "anthropic-compat", "openai-compat", *PROVIDER_PRESETS)
_DEFAULT_KEYS = {"provider", "model", "region", "project", "base_url", "max_repos_per_run"}
_TOP_KEYS = {"version", "fleet", "defaults", "service", "trust", "ledger"}
_SERVICE_KEYS = {"id", "repo", "path", "language", "roles", "signer_ed25519_public_keys",
                 "max_signature_lifetime", "external_verifiers", "self_verifies",
                 "mode_config", "peer_keys_config"}
_ID = re.compile(r"[a-z0-9][a-z0-9._-]{0,62}")
_MAX_REPOS_DEFAULT = 5


class ManifestError(ValueError):
    pass


@dataclass(frozen=True)
class Service:
    id: str
    repo: str
    path: str
    language: str
    roles: frozenset
    signer_ed25519_public_keys: tuple
    max_signature_lifetime_s: int
    external_verifiers: str
    self_verifies: bool
    mode_config: dict | None
    peer_keys_config: dict | None


@dataclass(frozen=True)
class Trust:
    verifier: str
    signer: str


@dataclass(frozen=True)
class Fleet:
    version: int
    name: str
    defaults: dict
    services: dict
    trust: tuple
    ledger: dict


def parse_duration(s):
    m = _DURATION.fullmatch(s) if isinstance(s, str) else None
    if not m or int(m.group(1)) < 1:
        raise ManifestError(f"invalid duration {s!r}: expected a positive <n>[smhd]")
    return int(m.group(1)) * _UNITS[m.group(2)]


def _table(v, where):
    if not isinstance(v, dict):
        raise ManifestError(f"{where} must be a table")
    return v


def _no_unknown(d, allowed, where):
    for k in d:
        if k not in allowed:
            raise ManifestError(f"unknown key {k!r} in {where}")


def _str(d, k, where, required=True, default=None):
    if k not in d:
        if required:
            raise ManifestError(f"{where}: missing required key {k!r}")
        return default
    v = d[k]
    if not isinstance(v, str) or not v:
        raise ManifestError(f"{where}: {k} must be a non-empty string")
    return v


def _exact_table(d, k, keys, where):
    if k not in d:
        return None
    t = _table(d[k], f"{where}.{k}")
    if set(t) != keys:
        extra = sorted(set(t) - keys)
        raise ManifestError(f"{where}: {k} must have exactly the keys {sorted(keys)}"
                            + (f" (unknown key {extra[0]!r})" if extra else ""))
    for kk in keys:
        if not isinstance(t[kk], str) or not t[kk]:
            raise ManifestError(f"{where}: {k}.{kk} must be a non-empty string")
    return dict(t)


def _fp_list(d, k, where):
    v = d.get(k)
    if not isinstance(v, list) or not v:
        raise ManifestError(f"{where}: {k} must be a non-empty list of 64-hex fingerprints")
    for x in v:
        if not isinstance(x, str) or not _HEX64.fullmatch(x):
            raise ManifestError(f"{where}: {k} entries must be 64 lowercase hex characters")
    if len(set(v)) != len(v):
        raise ManifestError(f"{where}: {k} has duplicate fingerprints")
    return list(v)


def _defaults(raw):
    d = _table(raw, "[defaults]")
    _no_unknown(d, _DEFAULT_KEYS, "[defaults]")
    out = {}
    for k in ("model", "region", "project", "base_url"):
        if k in d:
            out[k] = _str(d, k, "[defaults]")
    if "provider" in d:
        if d["provider"] not in _PROVIDERS:
            raise ManifestError(f"[defaults]: provider must be one of {list(_PROVIDERS)}")
        out["provider"] = d["provider"]
    n = d.get("max_repos_per_run", _MAX_REPOS_DEFAULT)
    if isinstance(n, bool) or not isinstance(n, int) or n < 1:
        raise ManifestError("[defaults]: max_repos_per_run must be an integer >= 1")
    out["max_repos_per_run"] = n
    return out


def _service(raw, i):
    where = f"[[service]] #{i + 1}"
    d = _table(raw, where)
    _no_unknown(d, _SERVICE_KEYS, where)
    sid = _str(d, "id", where)
    if not _ID.fullmatch(sid) or ".." in sid:
        raise ManifestError(f"{where}: id {sid!r} must match [a-z0-9][a-z0-9._-]{{0,62}} and not contain '..'")
    where = f"service {sid!r}"
    roles = d.get("roles")
    if (not isinstance(roles, list) or not roles
            or any(not isinstance(r, str) or r not in _ROLES for r in roles)):
        raise ManifestError(f"{where}: roles must be a non-empty subset of {sorted(_ROLES)}")
    roles = frozenset(roles)
    signer = "signer" in roles
    keys, lifetime = (), 0
    if signer:
        raw_keys = d.get("signer_ed25519_public_keys")
        if not isinstance(raw_keys, list) or not raw_keys:
            raise ManifestError(f"{where}: a signer needs a non-empty signer_ed25519_public_keys")
        ks = []
        for k in raw_keys:
            k = k.lower() if isinstance(k, str) else k
            if not isinstance(k, str) or not _HEX64.fullmatch(k):
                raise ManifestError(f"{where}: signer_ed25519_public_keys entries must be 64 hex characters")
            ks.append(k)
        if len(set(ks)) != len(ks):
            raise ManifestError(f"{where}: signer_ed25519_public_keys has duplicate keys")
        keys = tuple(ks)
        if "max_signature_lifetime" not in d:
            raise ManifestError(f"{where}: a signer needs max_signature_lifetime")
    elif "signer_ed25519_public_keys" in d:
        raise ManifestError(f"{where}: signer_ed25519_public_keys is only for signers")
    if "max_signature_lifetime" in d:
        lifetime = parse_duration(d["max_signature_lifetime"])
    ext = d.get("external_verifiers", "none")
    if ext not in _EXTERNAL:
        raise ManifestError(f"{where}: external_verifiers must be one of {list(_EXTERNAL)}")
    if "self_verifies" in d:
        if not signer:
            raise ManifestError(f"{where}: self_verifies is only meaningful for signers")
        if not isinstance(d["self_verifies"], bool):
            raise ManifestError(f"{where}: self_verifies must be a boolean")
    peer = _exact_table(d, "peer_keys_config", {"file"}, where)
    if peer is not None and "verifier" not in roles:
        raise ManifestError(f"{where}: only verifiers may have peer_keys_config")
    return Service(
        id=sid, repo=_str(d, "repo", where), path=_str(d, "path", where, False, "."),
        language=_str(d, "language", where), roles=roles, signer_ed25519_public_keys=keys,
        max_signature_lifetime_s=lifetime, external_verifiers=ext,
        self_verifies=d.get("self_verifies", True) if signer else False,
        mode_config=_exact_table(d, "mode_config", {"file", "key"}, where),
        peer_keys_config=peer)


def load(path):
    try:
        with open(path, "rb") as f:
            raw = tomllib.load(f)
    except (OSError, tomllib.TOMLDecodeError) as e:
        raise ManifestError(f"cannot read manifest {path}: {e}") from e
    _no_unknown(raw, _TOP_KEYS, "manifest")
    version = raw.get("version")
    if isinstance(version, bool) or version != 1:
        raise ManifestError("version must be 1")
    name = _str(raw, "fleet", "manifest")
    defaults = _defaults(raw.get("defaults", {}))
    svc_raw = raw.get("service", [])
    if not isinstance(svc_raw, list):
        raise ManifestError("[[service]] must be an array of tables")
    services = {}
    for i, s in enumerate(svc_raw):
        svc = _service(s, i)
        if svc.id in services:
            raise ManifestError(f"duplicate service id {svc.id!r}")
        services[svc.id] = svc
    trust_raw = raw.get("trust", [])
    if not isinstance(trust_raw, list):
        raise ManifestError("[[trust]] must be an array of tables")
    trust = []
    for i, t in enumerate(trust_raw):
        where = f"[[trust]] #{i + 1}"
        t = _table(t, where)
        _no_unknown(t, {"verifier", "signer"}, where)
        v, s = _str(t, "verifier", where), _str(t, "signer", where)
        for sid, role in ((v, "verifier"), (s, "signer")):
            if sid not in services:
                raise ManifestError(f"{where}: unknown service {sid!r}")
            if role not in services[sid].roles:
                raise ManifestError(f"{where}: service {sid!r} does not have the {role} role")
        if v == s:
            raise ManifestError(f"{where}: self-edge on {v!r} (use self_verifies instead)")
        if Trust(verifier=v, signer=s) in trust:
            raise ManifestError(f"{where}: duplicate edge {v!r} -> {s!r}")
        trust.append(Trust(verifier=v, signer=s))
    if "ledger" not in raw:
        raise ManifestError("missing required [ledger] table")
    led = _table(raw["ledger"], "[ledger]")
    _no_unknown(led, {"writers", "operators"}, "[ledger]")
    ledger = {"writers": _fp_list(led, "writers", "[ledger]"),
              "operators": _fp_list(led, "operators", "[ledger]")}
    return Fleet(version=1, name=name, defaults=defaults, services=services,
                 trust=tuple(trust), ledger=ledger)


def ledger_sha3_of(writers, operators):
    """SHA3-256 of the [ledger] table; shared with the ledger so both hash it the same way."""
    table = {"writers": sorted(writers), "operators": sorted(operators)}
    return hashlib.sha3_256(canonical_json(table)).hexdigest()


def graph_sha3(fleet):
    """SHA3-256 of everything the unlock rules read from the manifest graph: per service id, repo, path, language,
    roles, signer keys, signature lifetime, external_verifiers, self_verifies; and the [[trust]] edges. Canonical
    (sorted) so the order in the file does not matter. mode_config / peer_keys_config are deliberately left out:
    they change where a pull request goes, not what is safe."""
    services = [{"id": s.id, "repo": s.repo, "path": s.path, "language": s.language, "roles": sorted(s.roles),
                 "signer_ed25519_public_keys": sorted(s.signer_ed25519_public_keys),
                 "max_signature_lifetime_s": s.max_signature_lifetime_s, "external_verifiers": s.external_verifiers,
                 "self_verifies": bool(s.self_verifies)} for _, s in sorted(fleet.services.items())]
    trust = sorted([t.verifier, t.signer] for t in fleet.trust)
    return hashlib.sha3_256(canonical_json({"services": services, "trust": trust})).hexdigest()


def ledger_table_sha3(fleet):
    return ledger_sha3_of(fleet.ledger["writers"], fleet.ledger["operators"])
