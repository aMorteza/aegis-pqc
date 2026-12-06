"""Read-only exploration tools for the agent loop. Never writes to the tree.

Every file is scrubbed whole (extended patterns) before it is windowed or searched, so a partial read never cuts a
secret out of its pattern; every result is scrubbed again, then truncated on a UTF-8 boundary. Name checks
(protected and hidden dirs, secret files, denied paths) compare NFC-normalized, casefolded names: darwin's default
filesystem is case- and normalization-insensitive and `os.path.normcase` is a no-op there. Denied paths are also
refused by file identity (st_dev, st_ino), so a spelling no name check anticipates still cannot reach them."""
from __future__ import annotations

import ast
import fnmatch
import json
import os
import re
import unicodedata
from dataclasses import dataclass

import jsonschema

from aegis.inference.port import ToolSpec
from aegis.inference.scrub import scrub

_PROTECTED = frozenset({".git", ".aegis"})
_HIDDEN = frozenset({".git", ".aegis", "__pycache__", ".pytest_cache", "node_modules", ".venv"})
# Well-known secret files, matched on the casefolded basename: refused and hidden.
_SECRET_NAMES = frozenset({".env", ".npmrc", ".pypirc", ".netrc", "credentials"})
_SECRET_GLOBS = (".env.*", "*.pem", "*.key", "id_rsa*", "id_dsa*", "id_ecdsa*", "id_ed25519*", "*.p12", "*.pfx",
                 "*.jks", "*.keystore", "credentials.*")
_PLACEHOLDER = re.compile(r"<REDACTED:[a-z-]+:[0-9a-f]{8}>")
_MAX_READ_LINES = 400
_MAX_REF_HITS = 200
_MAX_SEARCH_BYTES = 1 << 20
_MANIFESTS = ("pyproject.toml", "setup.cfg", "package.json", "go.mod", "Cargo.toml")

TOOLS: list[ToolSpec] = [
    ToolSpec("list_files", "List tree-relative file paths, optionally filtered by glob.", {
        "type": "object",
        "properties": {"glob": {"type": "string"},
                       "limit": {"type": "integer", "minimum": 1, "maximum": 500}},
        "additionalProperties": False}),
    ToolSpec("read_file_range", "Read numbered lines from a file (default at most 400 lines).", {
        "type": "object",
        "properties": {"path": {"type": "string"},
                       "start": {"type": "integer", "minimum": 1},
                       "end": {"type": "integer", "minimum": 1}},
        "required": ["path"], "additionalProperties": False}),
    ToolSpec("search_symbol", "Find definitions of a function, class, or variable by name.", {
        "type": "object", "properties": {"name": {"type": "string", "minLength": 1}},
        "required": ["name"], "additionalProperties": False}),
    ToolSpec("find_references", "Word-boundary search for a name across text files.", {
        "type": "object",
        "properties": {"name": {"type": "string", "minLength": 1}, "path": {"type": "string"}},
        "required": ["name"], "additionalProperties": False}),
    ToolSpec("inspect_manifest", "Show dependency manifests and allowed dependencies.", {
        "type": "object", "properties": {}, "additionalProperties": False}),
]
_SCHEMAS = {t.name: t.parameters for t in TOOLS}


@dataclass(frozen=True)
class ToolResult:
    content: str
    redactions: int
    truncated: bool
    error: bool


class _Refused(Exception):
    pass


def _fold(name: str) -> str:
    """The form every name check compares: NFC, casefolded, NFC again (casefolding can denormalize)."""
    return unicodedata.normalize("NFC", unicodedata.normalize("NFC", name).casefold())


def _ident(path: str) -> tuple[int, int] | None:
    try:
        st = os.stat(path)
    except (OSError, ValueError):
        return None
    return st.st_dev, st.st_ino


def _secret_name(name: str) -> bool:
    n = _fold(name)
    return n in _SECRET_NAMES or any(fnmatch.fnmatchcase(n, g) for g in _SECRET_GLOBS)


def _safe(text: str) -> str:
    """Lone surrogates (valid in a Python str, not in UTF-8) become '?', so encoding never raises."""
    return text.encode("utf-8", "replace").decode("utf-8")


class Explorer:
    def __init__(self, root: str, allowed_dependencies: tuple[str, ...] = (),
                 max_bytes: int = 65536, denied: frozenset[str] = frozenset()):
        """denied: tree-relative paths refused and hidden, with everything under them (the orchestrator passes the
        repo's symlinks, which the run-tree copy dereferenced into regular files and dirs)."""
        self.root = os.path.realpath(root)
        self.allowed = tuple(allowed_dependencies)
        self.max_bytes = max_bytes
        # Both spellings of each path: as given (a backslash is a legal POSIX name character, and walks report the
        # literal name) and with `\\` as a separator (how _resolve reads a requested path). Identities are collected
        # for whichever exists; the name layer matches either.
        self._denied_raw = tuple(sorted({v.strip("/") for d in denied if d.strip("/")
                                         for v in (d, d.replace("\\", "/")) if v.strip("/")}))
        self.denied = frozenset(_fold(d) for d in self._denied_raw)
        self._ids = self._collect_ids()

    # -- public ------------------------------------------------------------
    def run(self, name: str, arguments: dict) -> ToolResult:
        """Never raises: any unexpected failure is a generic tool error (no exception text reaches the model)."""
        try:
            # Re-read every call: the orchestrator replaces the tree (new inodes) between attempts.
            self._ids = self._collect_ids()
            return self._dispatch(name, arguments)
        except Exception:
            return self._finish(f"{_safe(str(name))[:64]}: internal error", error=True)

    def _dispatch(self, name: str, arguments: dict) -> ToolResult:
        schema = _SCHEMAS.get(name)
        if schema is None:
            return self._finish(f"unknown tool: {_safe(str(name))[:64]}", error=True)
        try:
            jsonschema.validate(arguments, schema)
        except jsonschema.ValidationError as e:
            return self._finish(f"invalid arguments for {name}: {e.message}", error=True)
        try:
            return self._finish(getattr(self, "_" + name)(**arguments))
        except _Refused as e:
            return self._finish(str(e), error=True)
        except OSError as e:
            return self._finish(f"{name}: {e.strerror or e}", error=True)

    # -- helpers -----------------------------------------------------------
    def _finish(self, text: str, error: bool = False) -> ToolResult:
        # Tools already scrubbed the files they read; this pass catches the rest (paths, names) and adds nothing
        # for placeholders. The count is the placeholders in the result, so nothing is counted twice.
        text, _ = scrub(_safe(text), extended=True)
        n = len(_PLACEHOLDER.findall(text))
        raw = text.encode("utf-8")
        truncated = len(raw) > self.max_bytes
        if truncated:
            text = (raw[:self.max_bytes].decode("utf-8", errors="ignore")
                    + f"\n[truncated: {len(raw)} bytes]")
        return ToolResult(text, n, truncated, error)

    def _resolve(self, rel: str) -> str:
        norm = rel.replace("\\", "/")
        if os.path.isabs(rel) or ".." in norm.split("/"):
            raise _Refused(f"path refused: {rel}")
        self._check(os.path.normpath(norm).replace(os.sep, "/"), rel)
        full = os.path.realpath(os.path.join(self.root, rel))
        if full != self.root and not full.startswith(self.root + os.sep):
            raise _Refused(f"path refused (outside tree): {rel}")
        self._check(self._rel(full), rel)
        return full

    def _rel(self, full: str) -> str:
        return os.path.relpath(full, self.root).replace(os.sep, "/")

    def _collect_ids(self) -> frozenset[tuple[int, int]]:
        """(st_dev, st_ino) of every denied path in the tree and, for a denied dir, of every file and dir under it."""
        ids = set()
        for d in self._denied_raw:
            top = os.path.join(self.root, d)
            ident = _ident(top)
            if ident is None:
                continue
            ids.add(ident)
            if os.path.isdir(top):
                for dirpath, dirs, files in os.walk(top, followlinks=False):
                    ids.update(i for i in (_ident(os.path.join(dirpath, n)) for n in dirs + files) if i)
        return frozenset(ids)

    def _id_blocked(self, full: str, ancestors: bool) -> bool:
        """Is `full` (or, with ancestors, any dir between it and the root) a denied file or dir, by identity?"""
        if not self._ids:
            return False
        if _ident(full) in self._ids:
            return True
        p = os.path.dirname(full)
        while ancestors and p != self.root and p.startswith(self.root + os.sep):
            if _ident(p) in self._ids:
                return True
            p = os.path.dirname(p)
        return False

    def _blocked(self, rel: str, ancestors: bool = True) -> str | None:
        """Why a tree-relative path is refused, or None. Names are folded (NFC, casefold); denied paths are then
        matched by identity too. Walks pass ancestors=False: they never descend into a refused dir."""
        parts = [p for p in rel.split("/") if p not in ("", ".")]
        if not parts:
            return None
        if _fold(parts[0]) in _PROTECTED:
            return "path refused"
        low = _fold("/".join(parts))
        if any(low == d or low.startswith(d + "/") for d in self.denied):
            return "path refused"
        if any(_secret_name(p) for p in parts):  # a secret-named dir hides everything under it
            return "refused: secret file"
        if self._id_blocked(os.path.join(self.root, *parts), ancestors):
            return "path refused"
        return None

    def _check(self, rel: str, shown: str) -> None:
        why = self._blocked(rel)
        if why:
            raise _Refused(f"{why}: {shown}")

    def _walk(self, start: str | None = None):
        """Yield (relpath, fullpath) for regular files inside the tree, sorted."""
        base = start or self.root
        if self._blocked(self._rel(base)):
            return
        for dirpath, dirs, files in os.walk(base, followlinks=False):
            keep = []
            for d in sorted(dirs):
                full = os.path.join(dirpath, d)
                if _fold(d) in _HIDDEN or os.path.islink(full) or self._blocked(self._rel(full), False):
                    continue
                keep.append(d)
            dirs[:] = keep
            for f in sorted(files):
                full = os.path.join(dirpath, f)
                real = os.path.realpath(full)
                if not (real == self.root or real.startswith(self.root + os.sep)):
                    continue
                rel = self._rel(full)
                if not os.path.isfile(real) or self._blocked(rel, False) or self._blocked(self._rel(real), False):
                    continue
                yield rel, full

    @staticmethod
    def _scrubbed(full: str) -> str | None:
        """The whole file, scrubbed once, before any window or search sees it."""
        text = Explorer._text(full)
        return None if text is None else scrub(text, extended=True)[0]

    @staticmethod
    def _text(full: str) -> str | None:
        try:
            if os.path.getsize(full) > _MAX_SEARCH_BYTES:
                return None
            with open(full, "rb") as fh:
                data = fh.read()
        except OSError:
            return None
        if b"\0" in data[:8192]:
            return None
        return data.decode("utf-8", errors="replace")

    # -- tools -------------------------------------------------------------
    def _list_files(self, glob: str | None = None, limit: int = 500) -> str:
        out = []
        for rel, _ in self._walk():
            if glob and not fnmatch.fnmatch(rel, glob):
                continue
            out.append(rel)
            if len(out) >= limit:
                break
        return "\n".join(out)

    def _read_file_range(self, path: str, start: int = 1, end: int | None = None) -> str:
        full = self._resolve(path)
        if not os.path.isfile(full):
            raise _Refused(f"not a file: {path}")
        with open(full, "rb") as fh:
            if b"\0" in fh.read(8192):
                raise _Refused(f"binary file: {path}")
        text = self._scrubbed(full)
        if text is None:
            raise _Refused(f"file too large: {path}")
        if end is None:
            end = start + _MAX_READ_LINES - 1
        end = min(end, start + _MAX_READ_LINES - 1)
        lines = text.splitlines()
        return "\n".join(f"{i}: {lines[i - 1]}" for i in range(start, min(end, len(lines)) + 1))

    def _search_symbol(self, name: str) -> str:
        rx = re.compile(
            r"\b(def|func|fn|function|class|struct|interface|type)\s+" + re.escape(name) + r"\b")
        hits = []
        for rel, full in self._walk():
            text = self._scrubbed(full)
            if text is None:
                continue
            if rel.endswith(".py"):
                try:
                    hits += [f"{rel}:{ln}: {kind} {name}"
                             for ln, kind in _py_symbols(text, name)]
                    continue
                except SyntaxError:
                    pass
            for i, line in enumerate(text.splitlines(), 1):
                m = rx.search(line)
                if m:
                    hits.append(f"{rel}:{i}: {m.group(1)} {name}")
        return "\n".join(hits)

    def _find_references(self, name: str, path: str | None = None) -> str:
        rx = re.compile(r"\b" + re.escape(name) + r"\b")
        if path is None:
            files = self._walk()
        else:
            full = self._resolve(path)
            if os.path.isdir(full):
                files = self._walk(full)
            elif os.path.isfile(full):
                files = [(self._rel(full), full)]
            else:
                raise _Refused(f"not found: {path}")
        hits = []
        for rel, full in files:
            text = self._scrubbed(full)
            if text is None:
                continue
            for i, line in enumerate(text.splitlines(), 1):
                if rx.search(line):
                    hits.append(f"{rel}:{i}: {line.strip()}")
                    if len(hits) >= _MAX_REF_HITS:
                        return "\n".join(hits)
        return "\n".join(hits)

    def _inspect_manifest(self) -> str:
        out = []
        names = [n for n in sorted(os.listdir(self.root))
                 if n in _MANIFESTS or (n.startswith("requirements") and n.endswith(".txt"))]
        for n in names:
            full = os.path.join(self.root, n)
            real = os.path.realpath(full)
            if (not os.path.isfile(real) or not real.startswith(self.root + os.sep)
                    or self._blocked(n) or self._blocked(self._rel(real))):
                continue
            text = self._scrubbed(real) or ""
            out.append(f"== {n}")
            out += _dependency_lines(n, text)
        out.append("== allowed_dependencies")
        out += list(self.allowed)
        return "\n".join(out)


def _py_symbols(text: str, name: str):
    found = []
    tree = ast.parse(text)
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == name:
            found.append((node.lineno, "function"))
        elif isinstance(node, ast.ClassDef) and node.name == name:
            found.append((node.lineno, "class"))
    for node in tree.body:
        targets = []
        if isinstance(node, ast.Assign):
            targets = node.targets
        elif isinstance(node, (ast.AnnAssign, ast.AugAssign)):
            targets = [node.target]
        for t in targets:
            if isinstance(t, ast.Name) and t.id == name:
                found.append((node.lineno, "variable"))
    return sorted(found)


def _dependency_lines(fname: str, text: str) -> list[str]:
    lines = text.splitlines()
    if fname.startswith("requirements"):
        return [ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("#")]
    if fname == "package.json":
        try:
            data = json.loads(text)
        except ValueError:
            return []
        return [f"{k}: {v}" for sect in ("dependencies", "devDependencies")
                for k, v in sorted((data.get(sect) or {}).items())]
    if fname == "go.mod":
        return [ln.strip() for ln in lines if ln.strip().startswith("require")
                or (ln.startswith("\t") and ln.strip())]
    out, active = [], False
    for ln in lines:
        s = ln.strip()
        if s.startswith("["):
            active = "dependenc" in s
        elif (re.match(r"(dependencies|optional-dependencies)\b", s)
              and "[" in s and not s.endswith("]")) or s.startswith("install_requires"):
            active = True
        elif active and s and s != "]" and not s.startswith("#"):
            out.append(s)
        elif s == "]":
            active = False
    return out
