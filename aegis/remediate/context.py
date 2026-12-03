"""Context builder: the minimum code a model needs for one work item.

Deterministic. Includes the target files, files that reference them, and the
existing tests that reference them, within size caps. Everything returned is
untrusted repository content; the inference port fences and scrubs it."""
from __future__ import annotations

import os
import re

from ..inference import CodeFile
from ..rules import SKIP_DIRS
from .workitems import WorkItem, is_test_path

MAX_FILE_CHARS = 40_000
MAX_TOTAL_CHARS = 120_000
CODE_EXT = {".py", ".go", ".rs", ".ts", ".js", ".java"}
# Dependency manifests shown to the model so it sees what is already required (lockfiles carry no signal).
MANIFESTS = ("go.mod", "Cargo.toml")


class ContextTooLarge(Exception):
    """A target file exceeds the cap; patching a truncated target would be unsound, so the item HOLDs."""


def _walk(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
        for fn in sorted(filenames):
            if os.path.splitext(fn)[1] in CODE_EXT:
                yield os.path.relpath(os.path.join(dirpath, fn), root).replace("\\", "/")


def _read(root, rel):
    with open(os.path.join(root, rel), encoding="utf-8", errors="replace") as f:
        return f.read()


def _manifests(root: str, item: WorkItem) -> list[str]:
    """go.mod / Cargo.toml from the item's directory up to the repository root, nearest first."""
    found, d = [], os.path.normpath(item.directory or ".")
    while True:
        for name in MANIFESTS:
            rel = os.path.normpath(os.path.join(d, name)).replace("\\", "/")
            if os.path.isfile(os.path.join(root, rel)) and rel not in found:
                found.append(rel)
        if d in (".", ""):
            return found
        d = os.path.dirname(d) or "."


def build_context(root: str, item: WorkItem) -> tuple[CodeFile, ...]:
    stems = {os.path.splitext(os.path.basename(f))[0] for f in item.files}
    pattern = re.compile(r"\b(" + "|".join(map(re.escape, sorted(stems))) + r")\b") if stems else None
    targets, refs, tests = list(item.files), [], []
    for rel in _walk(root):
        if rel in item.files or pattern is None:
            continue
        if pattern.search(_read(root, rel)):
            (tests if is_test_path(rel) else refs).append(rel)
    manifests = _manifests(root, item)
    out, total = [], 0
    for rel in targets + manifests + refs + tests:
        text = _read(root, rel)
        if rel in targets and len(text) > MAX_FILE_CHARS:
            raise ContextTooLarge(f"{rel} is {len(text)} chars (cap {MAX_FILE_CHARS})")
        if len(text) > MAX_FILE_CHARS:
            text = text[:MAX_FILE_CHARS] + "\n# [truncated by Aegis context builder]\n"
        if total + len(text) > MAX_TOTAL_CHARS and rel not in targets:
            continue
        out.append(CodeFile(rel, text)); total += len(text)
    return tuple(out)
