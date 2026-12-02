"""Shallow call context for confirmed findings (blast radius, P2 item 10).

For every confirmed finding: its containing function (the stable-ID symbol), and the cheap call edges into that
function from the same file and from the other files of the same module (directory). An edge is a line, in code (not
a comment or string), that calls the function by name (`name(` or `.name(`), attributed to that line's enclosing
symbol. A constructor (`__init__`, `new`, a Java/C# constructor) is called through its class name.

This is lexical and per module, so it is cheap and language-agnostic (every language `classify` can lex); it can
both miss calls (dynamic dispatch, calls from other modules) and over-connect common names. It is a ranking signal for
the topology scorer, never a correctness claim. Findings at module level, in files that cannot be lexed, or below the
confidence threshold get no `call_context`."""
from __future__ import annotations

import os
import re

from .findings import enclosing_symbols, is_confirmed

_CTORS = {"__init__", "new", "constructor", "__new__"}
_SKIP = {"<module>", "main", "__call__", "init", "run", "get", "set", "test"}


def _callable_name(symbol: str) -> str | None:
    parts = symbol.split(".")
    if parts[-1] in _CTORS and len(parts) > 1:
        return parts[-2]
    if len(parts) > 1 and parts[-1] == parts[-2]:  # Java / C# constructor: Class.Class
        return parts[-1]
    name = parts[-1]
    return None if name in _SKIP or name.startswith("<") else name


def attach_call_context(findings: list, cache: dict) -> None:
    """cache: rel path -> (text, cls) for every scanned file (from scan_path)."""
    from .rules import LANGUAGES
    by_dir: dict[str, list] = {}
    prepared: dict[str, tuple] = {}
    for rel, (text, cls) in cache.items():
        if cls is None:
            continue
        lang = LANGUAGES.get(os.path.splitext(rel)[1].lower(), "")
        lines = text.splitlines()
        code = ["".join(ch if (i < len(cls[r]) and cls[r][i] == "c") else " " for i, ch in enumerate(l))
                for r, l in enumerate(lines)]
        prepared[rel] = (code, enclosing_symbols(text, lang, cls))
        by_dir.setdefault(os.path.dirname(rel), []).append(rel)
    memo: dict[tuple, tuple] = {}
    for f in findings:
        if not is_confirmed(f) or f["file"] not in prepared:
            continue
        sym = f.get("symbol", "<module>")
        name = _callable_name(sym)
        if sym == "<module>":
            continue
        key = (os.path.dirname(f["file"]), name, f["file"], sym)
        if key not in memo:
            same_file, same_module = set(), set()
            if name:
                rx = re.compile(r"(?<![\w$])" + re.escape(name) + r"\s*\(")
                defs = re.compile(r"\b(?:def|fn|func|function|class|struct|interface|type)\s+" + re.escape(name) + r"\b")
                for other in by_dir.get(os.path.dirname(f["file"]), ()):
                    code, syms = prepared[other]
                    for r, line in enumerate(code):
                        if not rx.search(line) or defs.search(line):
                            continue
                        caller = syms[r + 1] if r + 1 < len(syms) else "<module>"
                        if caller == sym or caller.startswith(sym + "."):
                            continue  # recursion or a nested helper of the function itself
                        (same_file if other == f["file"] else same_module).add(
                            caller if other == f["file"] else f"{other}::{caller}")
            memo[key] = (sorted(same_file), sorted(same_module))
        sf, sm = memo[key]
        f["call_context"] = {"function": sym, "same_file_callers": sf, "same_module_callers": sm,
                             "fan_in": len(sf) + len(sm)}
