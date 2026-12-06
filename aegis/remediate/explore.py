"""Read-only exploration tools for the agent loop. Never writes to the tree.

Every result is scrubbed, then truncated on a UTF-8 boundary."""
from __future__ import annotations

import ast
import fnmatch
import json
import os
import re
from dataclasses import dataclass

import jsonschema

from aegis.inference.port import ToolSpec
from aegis.inference.scrub import scrub

_HIDDEN = {".git", ".aegis", "__pycache__", ".pytest_cache", "node_modules", ".venv"}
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


class Explorer:
    def __init__(self, root: str, allowed_dependencies: tuple[str, ...] = (),
                 max_bytes: int = 65536):
        self.root = os.path.realpath(root)
        self.allowed = tuple(allowed_dependencies)
        self.max_bytes = max_bytes

    # -- public ------------------------------------------------------------
    def run(self, name: str, arguments: dict) -> ToolResult:
        schema = _SCHEMAS.get(name)
        if schema is None:
            return self._finish(f"unknown tool: {name}", error=True)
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
        text, n = scrub(text)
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
        if self._protected(os.path.join(self.root, os.path.normpath(norm))):
            raise _Refused(f"path refused: {rel}")
        full = os.path.realpath(os.path.join(self.root, rel))
        if full != self.root and not full.startswith(self.root + os.sep):
            raise _Refused(f"path refused (outside tree): {rel}")
        if self._protected(full):
            raise _Refused(f"path refused: {rel}")
        return full

    def _protected(self, full: str) -> bool:
        first = os.path.relpath(full, self.root).replace(os.sep, "/").split("/")[0]
        return first in (".git", ".aegis")

    def _walk(self, start: str | None = None):
        """Yield (relpath, fullpath) for regular files inside the tree, sorted."""
        base = start or self.root
        if self._protected(base):
            return
        for dirpath, dirs, files in os.walk(base, followlinks=False):
            dirs[:] = sorted(d for d in dirs if d not in _HIDDEN
                             and not os.path.islink(os.path.join(dirpath, d)))
            for f in sorted(files):
                full = os.path.join(dirpath, f)
                real = os.path.realpath(full)
                if not (real == self.root or real.startswith(self.root + os.sep)):
                    continue
                if not os.path.isfile(real) or self._protected(real):
                    continue
                yield os.path.relpath(full, self.root).replace(os.sep, "/"), full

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
        text = self._text(full)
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
            text = self._text(full)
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
                files = [(os.path.relpath(full, self.root).replace(os.sep, "/"), full)]
            else:
                raise _Refused(f"not found: {path}")
        hits = []
        for rel, full in files:
            text = self._text(full)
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
            if not os.path.isfile(real) or not real.startswith(self.root + os.sep):
                continue
            text = self._text(real) or ""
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
