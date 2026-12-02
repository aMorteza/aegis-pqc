"""Patch applier: the gate between a model's proposed diff and the code.

Rejects, before anything touches disk:
- paths that are absolute, contain '..', or point into .git
- files outside the work item's allowed paths
- deletions, renames, mode changes, symlinks and binary patches
- any change to test files (the test author writes new tests separately)
- CI and build scripts
- dependency manifests gaining anything but plain registry version requirements for
  allowlisted names, parsed per format (no git/path/registry/URL/VCS sources, renames or
  go.mod `replace`; a go.mod `// indirect` requirement is accepted only if no added Go
  code imports it)
- lockfiles (go.sum, Cargo.lock) changed without a manifest change next to them
- a mismatch between the diff's files and the proposal's declared `touches`
Then `git apply --check` and `git apply` inside the disposable tree.
"""
from __future__ import annotations

import os
import re
import subprocess
import tempfile
import tomllib
from dataclasses import dataclass, field

from .workitems import ALLOWED_DEPS, WorkItem, is_test_path

FORBIDDEN_PREFIXES = (".github/", ".gitlab-ci", ".circleci/", ".git/")
FORBIDDEN_NAMES = {"Makefile", "Dockerfile", "Jenkinsfile", "setup.py", "noxfile.py", "tox.ini", "conftest.py"}
MANIFESTS = {"requirements.txt", "pyproject.toml", "go.mod", "Cargo.toml", "package.json"}
# Lockfiles pin what the (allowlist-checked) manifest next to them resolves to; they carry no code.
LOCKFILES = {"go.sum": "go.mod", "Cargo.lock": "Cargo.toml"}
_HDR = re.compile(r"^(---|\+\+\+) (\S+)")


@dataclass
class ApplyResult:
    ok: bool
    errors: list = field(default_factory=list)
    paths: tuple = ()

    def feedback(self) -> str:
        return "Patch rejected by Aegis patch applier:\n" + "\n".join(f"- {e}" for e in self.errors)


def _strip(p: str) -> str:
    return p[2:] if p.startswith(("a/", "b/")) else p


def diff_paths(diff: str) -> tuple[list[tuple[str, str]], list[str]]:
    """Return ([(old, new), ...], errors) from unified diff headers."""
    pairs, errors, old = [], [], None
    for line in diff.splitlines():
        if line.startswith(("GIT binary patch", "Binary files ")):
            errors.append("binary patches are not allowed")
        if re.match(r"^(old mode|new mode|deleted file mode|rename from|rename to|similarity index|copy from)", line):
            errors.append(f"not allowed in a migration patch: {line.split(' ')[0]} {line.split(' ')[1]}")
        if re.match(r"^new file mode 120000", line):
            errors.append("symlinks are not allowed")
        m = _HDR.match(line)
        if not m:
            continue
        if m.group(1) == "---":
            old = m.group(2)
        elif old is not None:
            pairs.append((old, m.group(2))); old = None
    if not pairs:
        errors.append("no file headers found in diff")
    return pairs, errors


def check(diff: str, item: WorkItem, proposal: dict, tree: str) -> ApplyResult:
    pairs, errors = diff_paths(diff)
    paths = []
    for old, new in pairs:
        if new == "/dev/null":
            errors.append(f"deleting files is not allowed: {_strip(old)}"); continue
        p = _strip(new)
        if old != "/dev/null" and _strip(old) != p:
            errors.append(f"renames are not allowed: {_strip(old)} -> {p}")
        norm = os.path.normpath(p).replace("\\", "/")
        if p.startswith("/") or norm.startswith("..") or "/../" in f"/{p}/" or norm != p:
            errors.append(f"unsafe path: {p}"); continue
        paths.append(p)
        base = os.path.basename(p)
        if any(p.startswith(x) for x in FORBIDDEN_PREFIXES) or base in FORBIDDEN_NAMES:
            errors.append(f"CI/build files may not be changed: {p}")
        elif is_test_path(p):
            errors.append(f"test files may not be changed by the refactor: {p}")
        elif base in MANIFESTS:
            errors += _check_manifest(diff, p, item.language)
        elif base in LOCKFILES:
            manifest = os.path.join(os.path.dirname(p), LOCKFILES[base]).replace("\\", "/").lstrip("/")
            if manifest not in {_strip(n) for _, n in pairs}:
                errors.append(f"{p}: lockfile changed without a change to {manifest}")
        elif not any(p.startswith(a) for a in item.allowed_paths):
            errors.append(f"outside the work item's allowed paths {list(item.allowed_paths)}: {p}")
    declared = set(proposal.get("touches", []))
    if declared != set(paths):
        errors.append(f"declared touches {sorted(declared)} do not match the diff {sorted(set(paths))}")
    allowed = set(ALLOWED_DEPS.get(item.language, ()))
    for d in proposal.get("new_dependencies", []):
        if d["name"] not in allowed:
            errors.append(f"dependency not on the allowlist: {d['name']}")
    if not errors:
        errors += _git_apply(diff, tree, check_only=True)
    return ApplyResult(not errors, errors, tuple(paths))


def _check_manifest(diff: str, path: str, language: str) -> list[str]:
    """Each added manifest line must be structure (a comment, a block/section opener) or a plain
    registry version requirement for an allowlisted name. Sources (git/path/registry/URL/VCS),
    renames (`package =`), go.mod `replace`/`exclude`/`retract` and the like are all rejected."""
    allowed = {_norm_dep(a) for a in ALLOWED_DEPS.get(language, ())}
    base = os.path.basename(path)
    errs, in_file, section = [], False, None
    for line in diff.splitlines():
        if line.startswith("+++ "):
            in_file, section = _strip(line[4:].strip()) == path, None
            continue
        if line.startswith("--- ") or not in_file:
            continue
        body = line[1:].strip()
        if line.startswith("-") and body:
            errs.append(f"removing lines from {path} is not allowed")
            continue
        if base == "Cargo.toml" and re.match(r"^\[.*\]$", body.split("#")[0].strip()):
            section = body.split("#")[0].strip()  # tracked over context and added lines alike
        if not line.startswith("+") or not body:
            continue
        if base == "go.mod":
            err = _go_mod_line(diff, body, set(ALLOWED_DEPS.get(language, ())))
        elif base == "Cargo.toml":
            err = _cargo_line(body, allowed, section)
        elif base == "requirements.txt":
            err = _requirements_line(body, allowed)
        elif base == "pyproject.toml":
            err = _pyproject_line(body, allowed)
        else:
            err = _package_json_line(body, allowed)
        if err:
            errs.append(f"{path}: {err}: {body[:80]}")
    return errs


_GO_VERSION = r"v\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?"
_GO_REQ = re.compile(rf"^(?:require\s+)?(\S+)\s+({_GO_VERSION})(\s+// indirect)?$")
_CARGO_VERSION = re.compile(r"^[0-9A-Za-z.*^~=<>, +-]+$")
_CARGO_SAFE_KEYS = {"version", "features", "default-features", "default_features", "optional"}
_CARGO_DEP_SECTIONS = re.compile(r"^\[(?:target\.[^\]]+\.)?(?:dev-|build-)?dependencies\]$")
_PEP508 = re.compile(
    r"^([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)\s*(\[[A-Za-z0-9._,\s-]*\])?\s*"
    r"((?:(?:===|==|!=|<=|>=|~=|<|>)\s*[0-9A-Za-z.*+!-]+\s*,?\s*)*)"
    r"(;[^@/\\:]*)?$")
_POETRY_VERSION = re.compile(r"^[0-9A-Za-z.*^~=<>!, |-]+$")
_POETRY_SAFE_KEYS = {"version", "extras", "optional", "markers", "python"}
_NPM_RANGE = re.compile(r'^"(@?[\w.-]+(?:/[\w.-]+)?)"\s*:\s*"([\w.*^~<>=| -]+)",?$')


def _norm_dep(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _go_mod_line(diff: str, body: str, allowed: set) -> str | None:
    if body in ("require (", ")") or body.startswith("//"):
        return None
    m = _GO_REQ.match(body)
    if not m:
        return "only `require <module> <version>` lines may be added"
    module, indirect = m.group(1), bool(m.group(3))
    if module in allowed:
        return None
    if indirect:
        return "`// indirect` requirement is imported by the patch" if _go_imports_added(diff, module) else None
    return "added line is not an allowlisted dependency"


def _cargo_line(body: str, allowed: set, section: str | None) -> str | None:
    if body.startswith("#"):
        return None
    if body == "[dependencies]":
        return None
    if body.startswith("["):
        return "only a `[dependencies]` header may be added"
    if section is not None and not _CARGO_DEP_SECTIONS.match(section):
        return f"dependencies may only be added under a dependencies table, not {section}"
    try:
        doc = tomllib.loads(body)
    except tomllib.TOMLDecodeError:
        return "added line is not a plain `name = \"version\"` dependency"
    if len(doc) != 1:
        return "one dependency per line"
    ((name, spec),) = doc.items()
    if _norm_dep(name) not in allowed:
        return "added line is not an allowlisted dependency"
    if isinstance(spec, str):
        ver = spec
    elif isinstance(spec, dict) and set(spec) <= _CARGO_SAFE_KEYS and isinstance(spec.get("version"), str):
        ver = spec["version"]
    else:
        return "only a registry version requirement is allowed (no git/path/registry/package/workspace)"
    return None if _CARGO_VERSION.match(ver) else "version requirement is not a plain registry version"


def _requirement(req: str, allowed: set) -> str | None:
    m = _PEP508.match(req.strip())
    if not m:
        return "only `name[extras] <version specifiers>` requirements are allowed (no URLs, VCS or options)"
    return None if _norm_dep(m.group(1)) in allowed else "added line is not an allowlisted dependency"


def _requirements_line(body: str, allowed: set) -> str | None:
    if body.startswith("#"):
        return None
    return _requirement(re.sub(r"\s+#.*$", "", body), allowed)


def _pyproject_line(body: str, allowed: set) -> str | None:
    if body.startswith("#") or body in ("[dependencies]", "[tool.poetry.dependencies]", "]", "dependencies = ["):
        return None
    m = re.match(r"""^(["'])([^"']*)\1\s*,?\s*(#.*)?$""", body)  # an item of a PEP 621 `dependencies` array
    if m:
        return _requirement(m.group(2), allowed)
    try:
        doc = tomllib.loads(body)
    except tomllib.TOMLDecodeError:
        return "added line is not a plain dependency requirement"
    if len(doc) != 1:
        return "one dependency per line"
    ((name, spec),) = doc.items()
    if name in ("dependencies", "optional-dependencies") and isinstance(spec, list):  # one-line array
        for r in spec:
            if not isinstance(r, str) or (e := _requirement(r, allowed)):
                return e or "dependency array items must be strings"
        return None
    if _norm_dep(name) not in allowed:
        return "added line is not an allowlisted dependency"
    if isinstance(spec, dict) and set(spec) <= _POETRY_SAFE_KEYS and isinstance(spec.get("version"), str):
        spec = spec["version"]
    if isinstance(spec, str) and _POETRY_VERSION.match(spec):
        return None
    return "only a registry version requirement is allowed (no git/path/url/source)"


def _package_json_line(body: str, allowed: set) -> str | None:
    m = _NPM_RANGE.match(body)
    if not m:
        return "only `\"name\": \"<semver range>\"` lines may be added"
    return None if _norm_dep(m.group(1)) in allowed else "added line is not an allowlisted dependency"


def _go_imports_added(diff: str, module: str) -> bool:
    """Does any line the diff adds to a .go file import `module` (or a package inside it)?"""
    in_go = False
    for line in diff.splitlines():
        if line.startswith("+++ "):
            in_go = line.rstrip().endswith(".go")
        elif in_go and line.startswith("+") and re.search(rf'"{re.escape(module)}(/[^"]*)?"', line):
            return True
    return False


def _git_apply(diff: str, tree: str, check_only: bool) -> list[str]:
    with tempfile.NamedTemporaryFile("w", suffix=".patch", delete=False) as f:
        f.write(diff if diff.endswith("\n") else diff + "\n"); name = f.name
    try:
        argv = ["git", "apply", "--whitespace=nowarn", "-p1"] + (["--check"] if check_only else []) + [name]
        r = subprocess.run(argv, cwd=tree, capture_output=True, text=True, timeout=60, check=False,
                           env={**os.environ, "GIT_CEILING_DIRECTORIES": os.path.dirname(os.path.abspath(tree))})
        return [] if r.returncode == 0 else [f"git apply failed: {r.stderr.strip()[:500]}"]
    finally:
        os.unlink(name)


def apply(diff: str, item: WorkItem, proposal: dict, tree: str) -> ApplyResult:
    res = check(diff, item, proposal, tree)
    if res.ok:
        errs = _git_apply(diff, tree, check_only=False)
        if errs:
            return ApplyResult(False, errs, res.paths)
    return res
