"""Dependency resolution for a target repository: phase (a) of a two-phase sandbox run.

Tests run with no network (phase b), so the repository's declared Python
dependencies are resolved first, with network, into a content-addressed cache:

1. ``plan_dependencies(tree)`` reads the manifests at the repository root
   (``uv.lock`` > ``poetry.lock`` > ``requirements*.txt`` + static
   ``pyproject.toml`` dependencies) and turns them into one normalized
   requirements file. It never executes repository code: no ``setup.py``, no
   build backend, no ``pip install .``. Anything that would need code execution
   or would let the repository pick where packages come from (``-e``, VCS/URL/path
   requirements, ``--index-url``/``--extra-index-url``/``--find-links``, dynamic
   ``pyproject`` dependencies) is refused with a ``ManifestError``.
2. ``resolve(plan, runner, ...)`` installs that file into a staging directory in a
   container *with* network, where only the generated file is mounted (never the
   repository tree), wheels only (``--only-binary=:all:``, so no sdist build code
   runs), from an operator-chosen index, with ``--require-hashes --no-deps`` when
   the lock carries hashes. The staging directory is then atomically renamed into
   ``<cache_root>/<cache_key>``. The cache key covers the requirements, the index,
   the pip flags and the image digest, so reruns skip phase (a).
3. The resolved set ``[{name, version, hash}]`` and its SHA3-256 go into the run
   record and the signed bundle subject. ``mode`` says how much that hash pins:
   ``locked-hashes`` (every file hash-pinned by the lock), ``pinned`` (top-level
   ``==`` pins, transitive set resolved at run time) or ``unpinned-resolved``.

Resolution must happen once per run, from the pristine repository copy, before any
patch: a model-written manifest must never reach a networked container.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shutil
import sys
import tomllib
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

from .attest import canonical_json

RESOLVER_VERSION = "1"
DEFAULT_INDEX = "https://pypi.org/simple"
PIP_FLAGS = ("--isolated", "--no-input", "--disable-pip-version-check", "--no-cache-dir", "--progress-bar", "off",
             "--only-binary=:all:")
HASHED_FLAGS = ("--require-hashes", "--no-deps")  # complete lock files only

# requirements files considered at the repo root (and in requirements/); docs/lint/release extras are skipped
_REQ_SKIP = re.compile(r"(?<![a-z0-9])(docs?|lint|typing|mypy|release|publish|bench)(?![a-z0-9])", re.I)
LOCKFILES = ("uv.lock", "poetry.lock")
_TEST_EXTRAS = ("test", "tests", "testing", "dev", "develop")
_NAME = r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
_REQ_LINE = re.compile(rf"^\s*({_NAME})\s*(\[[A-Za-z0-9._,\s-]*\])?\s*([<>=!~][^;]*)?\s*(;.*)?$")
# requirement-file options a repository may use; everything else (index/link/editable/no-binary...) is refused
_SAFE_OPTS = ("--hash", "--prefer-binary")


class ManifestError(Exception):
    """The repository's manifests cannot be resolved safely (the run HOLDs with this reason)."""


class ResolveError(Exception):
    """Phase (a) ran and failed (the run HOLDs with this reason)."""


def normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def redact_url(url: str) -> str:
    """Drop userinfo (user:token@) from an index URL before it is recorded anywhere."""
    p = urlsplit(url)
    if p.username is None and p.password is None:
        return url
    host = p.hostname or ""
    if p.port:
        host += f":{p.port}"
    return urlunsplit((p.scheme, host, p.path, p.query, p.fragment))


def _redact_text(text: str, url: str) -> str:
    p = urlsplit(url)
    for secret in (p.password, p.username):
        if secret:
            text = text.replace(secret, "***")
    return text


@dataclass(frozen=True)
class DepPlan:
    sources: tuple[str, ...]  # manifest paths (relative to repo root) that were read
    manifest_sha3: str        # SHA3-256 over sorted (path, SHA3-256(content)) of those manifests
    requirements: str         # normalized requirements text handed to pip
    constraints: str          # normalized constraints text ("" if none)
    mode: str                 # locked-hashes | pinned | unpinned-resolved


@dataclass
class ResolvedDeps:
    plan: DepPlan
    site_dir: str             # host path, mounted read-only at /deps/site in phase (b)
    packages: list            # [{name, version, hash}]
    resolved_sha3: str
    site_tree_sha3: str
    cache_key: str
    index_url: str            # redacted
    image_id: str
    cached: bool = False
    extra: dict = field(default_factory=dict)

    def record(self) -> dict:
        return {"status": "resolved", "cached": self.cached, "mode": self.plan.mode, "sources": list(self.plan.sources),
                "manifest_sha3": self.plan.manifest_sha3, "index_url": self.index_url, "image_id": self.image_id,
                "cache_key": self.cache_key, "resolved_sha3": self.resolved_sha3,
                "site_tree_sha3": self.site_tree_sha3, "packages": self.packages}

    def subject(self) -> dict:
        """The part bound into the signed bundle subject."""
        return {"mode": self.plan.mode, "manifest_sha3": self.plan.manifest_sha3,
                "resolved_sha3": self.resolved_sha3, "package_count": len(self.packages)}


# --------------------------------------------------------------------------- manifests -> requirements

def _sha3(b: bytes) -> str:
    return hashlib.sha3_256(b).hexdigest()


def _read(root: str, rel: str) -> bytes:
    path = os.path.join(root, rel)
    if os.path.islink(path) or not _inside(root, path):
        # a symlinked manifest could carry a host file into the networked resolve phase
        raise ManifestError(f"{rel}: manifest is a symlink or outside the repository")
    with open(path, "rb") as fh:
        return fh.read()


def _inside(root: str, path: str) -> bool:
    root, path = os.path.realpath(root), os.path.realpath(path)
    return path == root or path.startswith(root + os.sep)


_VERSION = re.compile(r"^[A-Za-z0-9.+!_-]{1,64}$")
_HASH = re.compile(r"^(sha256:[0-9a-f]{64}|sha384:[0-9a-f]{96}|sha512:[0-9a-f]{128})$")


def _check_field(value, kind: str, pattern, where: str) -> str:
    """Values copied from lock files into requirement lines must not be able to inject pip options or lines."""
    if not isinstance(value, str) or not pattern.match(value):
        raise ManifestError(f"{where}: invalid {kind} {str(value)[:60]!r}")
    return value


def _check_marker(marker, where: str):
    if marker is None:
        return None
    if not isinstance(marker, str) or "--" in marker or any(c in marker for c in "\r\n\\#"):
        raise ManifestError(f"{where}: invalid environment marker {str(marker)[:60]!r}")
    return marker


def _check_requirement(req: str, where: str) -> str:
    req = req.strip()
    low = req.lower()
    if "--" in req or any(c in req for c in "\r\n"):
        raise ManifestError(f"{where}: requirement '{req[:80]}' carries options; only --hash is allowed, after it")
    if "://" in req or " @ " in req or "@" in req.split(";")[0] or low.startswith(("git+", "hg+", "svn+", "bzr+", "file:")):
        raise ManifestError(f"{where}: direct URL/VCS requirement '{req[:80]}' is not allowed (packages come only from the index)")
    if req.startswith((".", "/", "~")) or "\\" in req:
        raise ManifestError(f"{where}: local path requirement '{req[:80]}' is not allowed")
    if not _REQ_LINE.match(req):
        raise ManifestError(f"{where}: cannot parse requirement '{req[:80]}'")
    return req


def _logical_lines(text: str):
    buf = ""
    for raw in text.splitlines():
        line = raw.rstrip()
        if line.endswith("\\"):
            buf += line[:-1] + " "
            continue
        buf += line
        yield buf
        buf = ""
    if buf:
        yield buf


def _parse_req_file(root: str, rel: str, seen: set, reqs: list, cons: list, sources: list, constraint: bool = False):
    if rel in seen:
        return
    seen.add(rel)
    path = os.path.join(root, rel)
    if os.path.islink(path) or not _inside(root, path) or not os.path.isfile(path):
        raise ManifestError(f"{rel}: requirements file is a symlink, missing, or outside the repository")
    sources.append(rel)
    for n, line in enumerate(_logical_lines(_read(root, rel).decode("utf-8", "replace")), 1):
        line = re.sub(r"(^|\s)#.*$", "", line).strip()
        if not line:
            continue
        where = f"{rel}:{n}"
        if line.startswith("-"):
            opt, _, arg = line.partition(" ")
            opt, eq, val = opt.partition("=")
            arg = (val if eq else arg).strip()
            if opt in ("-r", "--requirement", "-c", "--constraint"):
                inc = os.path.normpath(os.path.join(os.path.dirname(rel), arg))
                _parse_req_file(root, inc, seen, reqs, cons, sources, constraint or opt in ("-c", "--constraint"))
                continue
            if opt in _SAFE_OPTS and opt != "--hash":
                continue
            raise ManifestError(f"{where}: option '{opt}' is not allowed in a resolved manifest "
                                "(index, link, editable and build options are set by the operator, never by the repository)")
        # split requirement from per-line options (--hash=...)
        parts = re.split(r"\s+(?=--)", line)
        req, opts = parts[0], parts[1:]
        for o in opts:
            if not o.startswith("--hash"):
                raise ManifestError(f"{where}: option '{o.split('=')[0]}' is not allowed on a requirement line")
        _check_requirement(req, where)
        hashes = [_check_field(o.split("=", 1)[1].strip() if "=" in o else "", "hash", _HASH, where) for o in opts]
        (cons if constraint else reqs).append((req, hashes))


def _requirement_files(root: str) -> list[str]:
    out = []
    for f in sorted(os.listdir(root)):
        if f.endswith(".txt") and "requirements" in f.lower() and not _REQ_SKIP.search(f):
            out.append(f)
    sub = os.path.join(root, "requirements")
    if os.path.isdir(sub) and _inside(root, sub):
        out += [f"requirements/{f}" for f in sorted(os.listdir(sub)) if f.endswith(".txt") and not _REQ_SKIP.search(f)]
    return [p for p in out if os.path.isfile(os.path.join(root, p))]


def _pyproject_reqs(root: str) -> tuple[list[str], dict | None]:
    path = os.path.join(root, "pyproject.toml")
    if not os.path.isfile(path):
        return [], None
    try:
        data = tomllib.loads(_read(root, "pyproject.toml").decode())
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as e:
        raise ManifestError(f"pyproject.toml: not valid TOML ({e})") from None
    proj = data.get("project") or {}
    dyn = set(proj.get("dynamic") or ())
    if dyn & {"dependencies", "optional-dependencies"}:
        raise ManifestError("pyproject.toml: dependencies are dynamic; resolving them would execute the build backend "
                            "(commit a lock file or requirements file)")
    reqs = list(proj.get("dependencies") or ())
    for extra, items in (proj.get("optional-dependencies") or {}).items():
        if normalize(extra) in _TEST_EXTRAS:
            reqs += list(items)
    groups = data.get("dependency-groups") or {}

    def expand(name, stack=()):
        if name in stack:
            raise ManifestError(f"pyproject.toml: dependency group cycle at '{name}'")
        out = []
        for item in groups.get(name) or ():
            if isinstance(item, dict) and "include-group" in item:
                out += expand(item["include-group"], stack + (name,))
            elif isinstance(item, str):
                out.append(item)
        return out
    for g in groups:
        reqs += expand(g)
    if not reqs and (data.get("tool") or {}).get("poetry", {}).get("dependencies"):
        poetry_deps = {k for k in data["tool"]["poetry"]["dependencies"] if k.lower() != "python"}
        if poetry_deps:
            raise ManifestError("pyproject.toml: Poetry dependencies without poetry.lock cannot be resolved "
                                "without Poetry (commit poetry.lock)")
    return reqs, data


def _edge_markers(edges: list[tuple[str, str | None]]) -> dict[str, str | None]:
    """name -> OR of incoming edge markers, or None if any edge is unconditional. pip evaluates the result
    inside the sandbox image, so markers are never evaluated on the host."""
    acc: dict[str, list] = {}
    for name, marker in edges:
        acc.setdefault(normalize(name), []).append(marker)
    out = {}
    for name, ms in acc.items():
        out[name] = None if any(m is None for m in ms) else " or ".join(f"({m})" for m in sorted(set(ms)))
    return out


def _locked_line(name: str, version: str, hashes: list[str], marker: str | None, where: str) -> str:
    _check_field(name, "package name", re.compile(rf"^{_NAME}$"), where)
    _check_field(version, "version", _VERSION, where)
    hashes = [_check_field(h, "hash", _HASH, where) for h in hashes]
    marker = _check_marker(marker, where)
    if not hashes:
        raise ManifestError(f"{name} {version}: the lock file has no wheel for it; building an sdist would execute "
                            "its build code, so it is not resolved")
    line = f"{name}=={version}"
    if marker:
        line += f" ; {marker}"
    return line + "".join(f" --hash={h}" for h in sorted(set(hashes)))


def _from_uv_lock(root: str) -> list[str]:
    try:
        data = tomllib.loads(_read(root, "uv.lock").decode())
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as e:
        raise ManifestError(f"uv.lock: not valid TOML ({e})") from None
    pkgs = data.get("package") or []
    edges = []
    for p in pkgs:
        deps = list(p.get("dependencies") or ())
        for d in (p.get("optional-dependencies") or {}).values():
            deps += d
        for d in (p.get("dev-dependencies") or {}).values():
            deps += d
        edges += [(d["name"], d.get("marker")) for d in deps if isinstance(d, dict) and "name" in d]
    markers = _edge_markers(edges)
    lines = []
    for p in pkgs:
        src = p.get("source") or {}
        if "editable" in src or "virtual" in src:
            continue  # the project itself (or a workspace member): its code is the code under test
        if set(src) & {"git", "url", "path", "directory"}:
            kind = next(iter(set(src) & {"git", "url", "path", "directory"}))
            raise ManifestError(f"uv.lock: {p.get('name')} comes from a {kind} source; only index packages are resolved")
        hashes = [w["hash"] for w in p.get("wheels") or () if w.get("hash")]
        lines.append(_locked_line(p.get("name"), p.get("version"), hashes, markers.get(normalize(str(p.get("name")))),
                                  "uv.lock"))
    return lines


def _from_poetry_lock(root: str) -> list[str]:
    try:
        data = tomllib.loads(_read(root, "poetry.lock").decode())
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as e:
        raise ManifestError(f"poetry.lock: not valid TOML ({e})") from None
    pkgs = data.get("package") or []
    edges = []
    for p in pkgs:
        for name, spec in (p.get("dependencies") or {}).items():
            specs = spec if isinstance(spec, list) else [spec]
            for s in specs:
                edges.append((name, s.get("markers") if isinstance(s, dict) else None))
    markers = _edge_markers(edges)
    lines = []
    for p in pkgs:
        if p.get("optional"):
            continue
        src = p.get("source") or {}
        if src.get("type") in ("git", "directory", "file", "url"):
            raise ManifestError(f"poetry.lock: {p.get('name')} comes from a {src['type']} source; only index packages are resolved")
        m = p.get("markers")
        if isinstance(m, dict):
            vals = sorted(set(v for v in m.values() if isinstance(v, str)))
            m = " or ".join(f"({v})" for v in vals) if vals and len(vals) == len(m) else None
        elif not isinstance(m, str):
            m = markers.get(normalize(str(p.get("name"))))
        hashes = [f["hash"] for f in p.get("files") or () if f.get("file", "").endswith(".whl") and f.get("hash")]
        lines.append(_locked_line(p.get("name"), p.get("version"), hashes, m, "poetry.lock"))
    return lines


def plan_dependencies(root: str) -> DepPlan | None:
    """Read the manifests at the repository root. None when the repository declares no dependencies."""
    sources: list[str] = []
    cons_lines: list[str] = []
    if os.path.isfile(os.path.join(root, "uv.lock")):
        sources, lines, mode = ["uv.lock"], _from_uv_lock(root), "locked-hashes"
    elif os.path.isfile(os.path.join(root, "poetry.lock")):
        sources, lines, mode = ["poetry.lock"], _from_poetry_lock(root), "locked-hashes"
    else:
        reqs: list = []
        cons: list = []
        seen: set = set()
        for rel in _requirement_files(root):
            _parse_req_file(root, rel, seen, reqs, cons, sources)
        py, data = _pyproject_reqs(root)
        if data is not None and py:
            sources.append("pyproject.toml")
            reqs += [(_check_requirement(r, "pyproject.toml"), []) for r in py]
        if not reqs:
            return None
        hashed = [bool(h) for _, h in reqs]
        if any(hashed) and not all(hashed):
            missing = next(r for r, h in reqs if not h)
            raise ManifestError(f"requirements are partially hash-pinned ('{missing[:60]}' has no --hash); pip refuses "
                                "mixed hash mode: hash every requirement or none")
        if all(hashed):
            if any("==" not in r for r, _ in reqs):
                raise ManifestError("hash-pinned requirements must all be pinned with '=='")
            mode = "locked-hashes"
        else:
            mode = "pinned" if all(re.search(r"===?", r) for r, _ in reqs) else "unpinned-resolved"
        lines = [r + "".join(f" --hash={h}" for h in hs) for r, hs in reqs]
        cons_lines = [r for r, _ in cons]
    if not lines:
        return None
    digest = _sha3(canonical_json(sorted([s, _sha3(_read(root, s))] for s in sources)))
    return DepPlan(tuple(sources), digest, "\n".join(lines) + "\n", "\n".join(cons_lines) + ("\n" if cons_lines else ""), mode)


# --------------------------------------------------------------------------- phase (a)

def site_tree_sha3(root: str) -> str:
    """SHA3-256 over every file in the installed site (bytecode included: Python loads it)."""
    h = hashlib.sha3_256()
    for d, dirs, files in os.walk(root):
        dirs.sort()
        for f in sorted(files + [x for x in dirs if os.path.islink(os.path.join(d, x))]):
            p = os.path.join(d, f)
            rel = os.path.relpath(p, root).replace("\\", "/")
            data = ("link:" + os.readlink(p)).encode() if os.path.islink(p) else open(p, "rb").read()
            h.update(rel.encode() + b"\0" + hashlib.sha3_256(data).digest())
    return h.hexdigest()


def pip_argv(plan: DepPlan, index_url: str) -> list[str]:
    """Arguments after `python -m pip`, with container paths under /deps."""
    argv = ["install", *PIP_FLAGS, "--target", "/deps/site", "--index-url", index_url,
            "--report", "/deps/report.json", "-r", "/deps/in/requirements.txt"]
    if plan.constraints:
        argv += ["-c", "/deps/in/constraints.txt"]
    if plan.mode == "locked-hashes":
        # --no-deps only for a complete lock; for a hand-written hashed requirements file pip's hash mode
        # must itself refuse a missing transitive dependency.
        argv += list(HASHED_FLAGS) if plan.sources[0] in LOCKFILES else ["--require-hashes"]
    return argv


def cache_key(plan: DepPlan, index_url: str, image_id: str) -> str:
    return _sha3(canonical_json({"resolver": RESOLVER_VERSION, "requirements": plan.requirements,
                                 "constraints": plan.constraints, "index": index_url, "image": image_id,
                                 "pip": pip_argv(plan, "<index>")}))


def _packages_from_report(path: str) -> list[dict]:
    with open(path) as fh:
        rep = json.load(fh)
    out = []
    for item in rep.get("install") or ():
        md, di = item.get("metadata") or {}, item.get("download_info") or {}
        ai = di.get("archive_info") or {}
        hashes = ai.get("hashes") or {}
        h = f"sha256:{hashes['sha256']}" if "sha256" in hashes else (ai.get("hash") or "").replace("=", ":", 1)
        out.append({"name": normalize(md.get("name", "")), "version": md.get("version", ""), "hash": h})
    return sorted(out, key=lambda p: (p["name"], p["version"]))


def resolved_set_sha3(packages: list[dict]) -> str:
    return _sha3(canonical_json(packages))


def default_cache_root() -> str:
    return os.environ.get("AEGIS_DEPS_CACHE") or os.path.join(os.path.expanduser("~"), ".cache", "aegis", "deps")


def _load_cached(plan: DepPlan, cdir: str, key: str, index_url: str, image_id: str) -> ResolvedDeps | None:
    meta = os.path.join(cdir, "resolved.json")
    site = os.path.join(cdir, "site")
    if not (os.path.isfile(meta) and os.path.isdir(site)):
        return None
    with open(meta) as fh:
        m = json.load(fh)
    if m.get("cache_key") != key or site_tree_sha3(site) != m.get("site_tree_sha3") \
            or resolved_set_sha3(m.get("packages", [])) != m.get("resolved_sha3"):
        return None  # tampered or partial: re-resolve
    return ResolvedDeps(plan, site, m["packages"], m["resolved_sha3"], m["site_tree_sha3"], key,
                        redact_url(index_url), image_id, cached=True)


def resolve(plan: DepPlan, runner, cache_root: str | None = None, index_url: str = DEFAULT_INDEX) -> ResolvedDeps:
    """Phase (a). Reuses <cache_root>/<key> when present and intact; otherwise installs with network into a fresh
    staging directory (only the generated requirements are mounted) and renames it into the cache."""
    cache_root = os.path.abspath(cache_root or default_cache_root())
    os.makedirs(cache_root, exist_ok=True)
    image_id = runner.image_id()
    key = cache_key(plan, index_url, image_id)
    cdir = os.path.join(cache_root, key)
    hit = _load_cached(plan, cdir, key, index_url, image_id)
    if hit:
        return hit
    if os.path.exists(cdir):
        shutil.rmtree(cdir)
    staging = os.path.join(cache_root, f".staging-{secrets.token_hex(8)}")
    try:
        for sub in ("in", "site", "tmp"):
            os.makedirs(os.path.join(staging, sub))
        with open(os.path.join(staging, "in", "requirements.txt"), "w") as fh:
            fh.write(plan.requirements)
        if plan.constraints:
            with open(os.path.join(staging, "in", "constraints.txt"), "w") as fh:
                fh.write(plan.constraints)
        try:
            r = runner.resolve(staging, pip_argv(plan, index_url))
        except OSError as e:
            raise ResolveError(f"resolve phase could not start ({type(e).__name__})") from None
        if not r.passed:
            tail = _redact_text((r.stdout + "\n" + r.stderr).strip(), index_url)
            err = [ln for ln in tail.splitlines() if "ERROR" in ln or "error" in ln.lower()]
            why = "timed out" if r.timed_out else (err[-1] if err else tail[-300:] or f"exit {r.returncode}")
            raise ResolveError(why[:500])
        report = os.path.join(staging, "report.json")
        if not os.path.isfile(report):
            raise ResolveError("pip produced no installation report")
        packages = _packages_from_report(report)
        shutil.rmtree(os.path.join(staging, "tmp"), ignore_errors=True)
        site = os.path.join(staging, "site")
        meta = {"cache_key": key, "packages": packages, "resolved_sha3": resolved_set_sha3(packages),
                "site_tree_sha3": site_tree_sha3(site), "mode": plan.mode, "sources": list(plan.sources),
                "manifest_sha3": plan.manifest_sha3, "index_url": redact_url(index_url), "image_id": image_id}
        with open(os.path.join(staging, "resolved.json"), "w") as fh:
            json.dump(meta, fh, indent=2)
        try:
            os.rename(staging, cdir)
        except OSError:  # a concurrent run won the race: use its result
            shutil.rmtree(staging, ignore_errors=True)
            hit = _load_cached(plan, cdir, key, index_url, image_id)
            if hit:
                return hit
            raise ResolveError("dependency cache entry could not be written") from None
        return ResolvedDeps(plan, os.path.join(cdir, "site"), packages, meta["resolved_sha3"], meta["site_tree_sha3"],
                            key, redact_url(index_url), image_id)
    finally:
        if os.path.exists(staging):
            shutil.rmtree(staging, ignore_errors=True)


def host_image_id() -> str:
    """Stand-in for an image digest on the unsandboxed backend."""
    try:
        import pip
        pv = pip.__version__
    except ImportError:
        pv = "?"
    return f"host:{sys.implementation.name}-{sys.version.split()[0]}-{sys.platform}-pip{pv}"
