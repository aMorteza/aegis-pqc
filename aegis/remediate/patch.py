"""Patch applier: the gate between a model's proposed diff and the code.

Rejects, before anything touches disk:
- paths that are absolute, contain '..', or point into .git
- files outside the work item's allowed paths
- deletions, renames, mode changes, symlinks and binary patches
- any change to test files (the test author writes new tests separately)
- CI and build scripts
- dependency manifests gaining packages that are not on the allowlist (a go.mod
  `// indirect` requirement is accepted only if no added Go code imports it)
- lockfiles (go.sum, Cargo.lock) changed without a manifest change next to them
- a mismatch between the diff's files and the proposal's declared `touches`
Then `git apply --check` and `git apply` inside the disposable tree.
"""
from __future__ import annotations

import os
import re
import subprocess
import tempfile
from dataclasses import dataclass, field

from .workitems import ALLOWED_DEPS, WorkItem, is_test_path

FORBIDDEN_PREFIXES = (".github/", ".gitlab-ci", ".circleci/", ".git/")
FORBIDDEN_NAMES = {"Makefile", "Dockerfile", "Jenkinsfile", "setup.py", "noxfile.py", "tox.ini", "conftest.py"}
MANIFESTS = {"requirements.txt", "pyproject.toml", "go.mod", "Cargo.toml", "package.json"}
# Lockfiles pin what the (allowlist-checked) manifest next to them resolves to; they carry no code.
LOCKFILES = {"go.sum": "go.mod", "Cargo.lock": "Cargo.toml"}
GO_INDIRECT = re.compile(r"^(?:require\s+)?(\S+)\s+v\S+\s+// indirect$")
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
    allowed = ALLOWED_DEPS.get(language, ())
    errs, in_file = [], False
    for line in diff.splitlines():
        if line.startswith("+++ "):
            in_file = _strip(line[4:].strip()) == path
            continue
        if line.startswith("--- "):
            continue
        if in_file and line.startswith("-") and line[1:].strip():
            errs.append(f"removing lines from {path} is not allowed")
        if in_file and line.startswith("+") and line[1:].strip():
            body = line[1:].strip()
            if body in ("require (", ")", "[dependencies]") or body.startswith("#"):
                continue
            ind = GO_INDIRECT.match(body) if path.endswith("go.mod") else None
            if ind:
                if _go_imports_added(diff, ind.group(1)):
                    errs.append(f"{path}: `// indirect` requirement is imported by the patch: {ind.group(1)}")
                continue
            if not any(re.search(rf"(^|[\s\"'=]){re.escape(a)}($|[\s\"'=<>~^@,\]])", body) for a in allowed):
                errs.append(f"{path}: added line is not an allowlisted dependency: {body[:80]}")
    return errs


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
