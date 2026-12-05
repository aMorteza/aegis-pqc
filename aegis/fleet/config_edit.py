"""One-key config file editors for fleet config pull requests (spec section 4).

`set_key` changes an existing scalar and nothing else. It never creates the file or the key, returns False on
anything ambiguous or unsupported, and writes atomically with the original mode.
"""
from __future__ import annotations

import json
import os
import re
import tempfile

_BAD_CHARS = re.compile(r"[\x00-\x1f\x7f\"'#\\`]")
_ENV_KEY = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_SEG = re.compile(r"^[A-Za-z0-9_-]+$")
_COMMENT_END = r"(?P<tail>[ \t]*(?:#.*)?)"


def _split_eol(line: str) -> tuple[str, str]:
    body = line.rstrip("\r\n")
    return body, line[len(body):]


def _scalar_value(raw: str) -> str | None:
    """Return the text of a plain/quoted scalar occupying `raw` (no comment), else None."""
    raw = raw.strip()
    if not raw:
        return None
    if raw[0] in "|>&*![{%@`":
        return None
    return raw


def _edit_env(lines: list[str], key: str, value: str) -> list[str] | None:
    if not _ENV_KEY.match(key):
        return None
    pat = re.compile(r"^(?P<head>\s*(?:export\s+)?" + re.escape(key) + r"=)(?P<val>.*?)(?P<tail>[ \t]+#.*)?$")
    hits = [(i, pat.match(_split_eol(ln)[0])) for i, ln in enumerate(lines)]
    hits = [(i, m) for i, m in hits if m]
    if len(hits) != 1:
        return None
    i, m = hits[0]
    eol = _split_eol(lines[i])[1]
    out = list(lines)
    out[i] = m.group("head") + value + (m.group("tail") or "") + eol
    return out


def _edit_toml(lines: list[str], dotted: str, value: str) -> list[str] | None:
    parts = dotted.split(".")
    if not all(_SEG.match(p) for p in parts):
        return None
    table, key = ".".join(parts[:-1]), parts[-1]
    header = re.compile(r"^\s*(\[\[?)\s*([^\]]*?)\s*\]\]?\s*(#.*)?$")
    kv = re.compile(r"^(?P<head>\s*" + re.escape(key) + r"\s*=\s*)(?P<val>\"[^\"\n]*\"|'[^'\n]*'|[^#\n]*?)" + _COMMENT_END + r"$")
    current = ""
    hits: list[tuple[int, re.Match]] = []
    delim: str | None = None  # open multi-line string delimiter carried across lines
    for i, ln in enumerate(lines):
        body = _split_eol(ln)[0]
        was_open = delim is not None
        # advance multi-line string state over this line
        pos = 0
        while pos < len(body):
            if delim is None:
                cands = [(body.find(d, pos), d) for d in ('"""', "'''") if body.find(d, pos) >= 0]
                if not cands:
                    break
                at, d = min(cands)
                delim, pos = d, at + 3
            else:
                at = body.find(delim, pos)
                if at < 0:
                    break
                delim, pos = None, at + 3
        if was_open:
            continue
        h = header.match(body)
        if h:
            current = ("\0array:" if h.group(1) == "[[" else "") + h.group(2)
            continue
        if current == table:
            m = kv.match(body)
            if m:
                if m.group("val").strip() == "" or m.group("val").startswith(('"""', "'''", "[", "{")):
                    return None
                hits.append((i, m))
    if len(hits) != 1:
        return None
    i, m = hits[0]
    eol = _split_eol(lines[i])[1]
    out = list(lines)
    out[i] = f'{m.group("head")}"{value}"{m.group("tail")}{eol}'
    return out


def _edit_yaml(lines: list[str], dotted: str, value: str) -> list[str] | None:
    parts = dotted.split(".")
    if not all(_SEG.match(p) for p in parts):
        return None
    bodies = [_split_eol(ln)[0] for ln in lines]
    if any("\t" in b[: len(b) - len(b.lstrip())] for b in bodies):
        return None
    if sum(1 for b in bodies if b.startswith("---")) > 1 or any(b.startswith("...") for b in bodies):
        return None

    def significant(b: str) -> bool:
        s = b.strip()
        return bool(s) and not s.startswith("#")

    def indent(b: str) -> int:
        return len(b) - len(b.lstrip(" "))

    start, end, parent_indent = 0, len(lines), -1
    for depth, seg in enumerate(parts):
        last = depth == len(parts) - 1
        child_indent = None
        for j in range(start, end):
            if significant(bodies[j]) and not bodies[j].startswith("---"):
                child_indent = indent(bodies[j])
                break
        if child_indent is None or child_indent <= parent_indent:
            return None
        pat = re.compile(r"^(?P<head>" + " " * child_indent + re.escape(seg) + r":[ ]+)(?P<rest>.*)$|^" + " " * child_indent + re.escape(seg) + r":[ ]*$")
        matches = [j for j in range(start, end) if significant(bodies[j]) and indent(bodies[j]) == child_indent and pat.match(bodies[j])]
        if len(matches) != 1:
            return None
        j = matches[0]
        m = pat.match(bodies[j])
        rest = m.group("rest") if m.group("head") else ""
        if last:
            cm = re.match(r"^(?P<val>\"[^\"\n]*\"|'[^'\n]*'|(?:[^#\s\"']|\s(?!#))(?:[^#]|(?<!\s)#)*?)" + _COMMENT_END + r"$", rest)
            if not cm or _scalar_value(cm.group("val")) is None:
                return None
            nxt = next((k for k in range(j + 1, len(lines)) if significant(bodies[k])), None)
            if nxt is not None and indent(bodies[nxt]) > child_indent:
                return None  # multi-line scalar continuation
            out = list(lines)
            eol = _split_eol(lines[j])[1]
            out[j] = f'{m.group("head")}"{value}"{cm.group("tail")}{eol}'
            return out
        if rest.strip() and not rest.strip().startswith("#"):
            return None  # parent must be a bare mapping key
        # descend: block of j = following lines more indented than child_indent
        k = j + 1
        while k < end and (not significant(bodies[k]) or indent(bodies[k]) > child_indent):
            k += 1
        start, end, parent_indent = j + 1, k, child_indent
    return None


def _edit_json(text: str, dotted: str, value: str) -> str | None:
    try:
        data = json.loads(text)
    except ValueError:
        return None
    node = data
    parts = dotted.split(".")
    for p in parts[:-1]:
        if not isinstance(node, dict) or p not in node:
            return None
        node = node[p]
    if not isinstance(node, dict) or parts[-1] not in node:
        return None
    if isinstance(node[parts[-1]], (dict, list)):
        return None
    node[parts[-1]] = value
    out = json.dumps(data, indent=2, ensure_ascii=False)
    return out + ("\n" if text.endswith("\n") else "")


def set_key(path: str, dotted_key: str, value: str, root: str | None = None) -> bool:
    """Set an existing scalar key to `value`. Returns False (file untouched) if it cannot be done safely.

    With `root` (the checkout), only symlinks at or below root are refused; ancestors of root may be symlinks
    (macOS /tmp, /var). Without it, no symlink anywhere in the path is accepted.
    """
    if not isinstance(value, str) or _has_bad_chars(value) or not dotted_key:
        return False
    if root is None:
        real = os.path.realpath(path)
        if real != os.path.abspath(path) or os.path.islink(path) or not os.path.isfile(real):
            return False
    else:
        real = _resolve_under_root(path, root)
        if real is None or not os.path.isfile(real):
            return False
    name = os.path.basename(real).lower()
    ext = os.path.splitext(name)[1]
    try:
        with open(real, "rb") as f:
            raw = f.read()
        text = raw.decode("utf-8")
    except (OSError, UnicodeDecodeError):
        return False
    if name == ".env" or name.startswith(".env.") or ext == ".env":
        kind = "env"
    elif ext in (".json", ".toml", ".yaml", ".yml"):
        kind = ext.lstrip(".")
    else:
        return False
    lines = text.splitlines(keepends=True)
    if kind == "json":
        new_text = _edit_json(text, dotted_key, value)
    else:
        edit = {"env": _edit_env, "toml": _edit_toml, "yaml": _edit_yaml, "yml": _edit_yaml}[kind]
        out = edit(lines, dotted_key, value)
        new_text = None if out is None else "".join(out)
    if new_text is None:
        return False
    if new_text == text:
        return True
    return _atomic_write(real, new_text)


def _resolve_under_root(path: str, root: str) -> str | None:
    root_real = os.path.realpath(root)
    ap = os.path.abspath(path)
    for base in (os.path.abspath(root), root_real):
        if ap == base or ap.startswith(base + os.sep):
            rel = os.path.relpath(ap, base)
            break
    else:
        return None
    cur = root_real
    for part in rel.split(os.sep):
        if part in ("", ".", ".."):
            return None
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            return None
    real = os.path.realpath(cur)
    if real != cur or not (real == root_real or real.startswith(root_real + os.sep)):
        return None
    return real


def _has_bad_chars(value: str) -> bool:
    return bool(_BAD_CHARS.search(value))


def _atomic_write(real: str, text: str) -> bool:
    d = os.path.dirname(real)
    tmp = None
    try:
        mode = os.stat(real).st_mode & 0o7777
        fd, tmp = tempfile.mkstemp(dir=d, prefix=".aegis-edit-")
        with os.fdopen(fd, "wb") as f:
            f.write(text.encode("utf-8"))
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, real)
        return True
    except OSError:
        if tmp and os.path.exists(tmp):
            os.unlink(tmp)
        return False
