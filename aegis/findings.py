"""Stable finding identity and per-finding evidence.

The stable ID (scanner framework amendment 5, like SARIF partialFingerprints):

    id = "F1-" + hex(SHA3-256(canonical_json(["aegis-finding-id/1", rule_id, path, symbol, text, ordinal])))[:32]

- path: repository-relative POSIX path.
- symbol: dotted name of the innermost enclosing function/class/impl ("<module>" at top level).
- text: the code part of the matched line (comments and trailing whitespace removed), whitespace collapsed;
  the whole line, normalized, when the line has no code part.
- ordinal: 0 for the first finding with the same (rule_id, path, symbol, text) in line order, 1 for the next, ...

So the ID survives lines inserted or removed elsewhere in the file, and changes when the enclosing symbol or the
matched code changes. `annotate` adds `id`, `symbol`, `matched_text`, `evidence` and `context_flags` to findings without changing
which findings exist (detection stays in scanner.py / ast_scan.py)."""
from __future__ import annotations

import ast
import hashlib
import io
import json
import os
import re
import tokenize

ID_DOMAIN = "aegis-finding-id/1"

# Evidence a finding can carry (policies require a subset; see aegis/remediate/workitems.py).
EVIDENCE = {
    "syntactic_match": "the rule matched the source line",
    "code": "at least one match lies in code, not in a comment, docstring or string literal",
    "ast_call_resolved": "a Python AST call to the crypto API was resolved through the file's imports",
}
# Context flags (classification, never a reason to drop a finding from the inventory).
FLAGS = {
    "test": "file is a test file",
    "comment": "every match lies in a comment or docstring: a mention, not a usage",
    "string_literal": "no match in code and at least one in a string literal",
    "unlexed": "the file could not be lexed for this language; code evidence unknown",
    "already_hybrid": "an Ed25519/X25519 finding in code that is already hybrid: its enclosing function also uses "
                      "ML-KEM/ML-DSA, or its enclosing class (the file, at module level) names a hybrid construction "
                      "such as mlkem768x25519",
    "wire_identifier": "a matched string literal is a protocol or algorithm identifier (SSH key type or KEX name, "
                       "JOSE crv/alg value); rewriting it breaks interoperability",
}

# ------------------------------------------------------------------ context: already-hybrid and wire identifiers

HYBRID_RULES = ("ED25519", "ECDH_X25519")
# ML-KEM / ML-DSA use (and their pre-standard names), matched on code and string characters only (not comments).
PQ_USE = re.compile(r"(?i)(?<![a-z])ml[-_]?(?:kem|dsa)|kyber|dilithium")
# A name for a hybrid (composite) construction: mlkem768x25519, X25519MLKEM768, ML-DSA-65-Ed25519, Ed25519-ML-DSA ...
HYBRID_MARK = re.compile(r"(?i)(?:ml[-_]?kem|kyber)[-_]?\d*[-_]?x25519|x25519[-_]?(?:ml[-_]?kem|kyber)"
                         r"|ml[-_]?dsa[-_]?\d*[-_]?ed25519|ed25519[-_]?ml[-_]?dsa")

_WIRE_EXACT = re.compile(
    r"(?:sk-)?ssh-(?:ed25519|ed448|rsa|dss)(?:-cert-v0\d@openssh\.com|@openssh\.com)?"  # SSH key / cert types
    r"|(?:sk-)?ecdsa-sha2-nistp\d+(?:-cert-v0\d@openssh\.com|@openssh\.com)?"
    r"|rsa-sha2-(?:256|512)(?:-cert-v0\d@openssh\.com)?"
    r"|curve(?:25519|448)-sha\d+(?:@libssh\.org)?"  # SSH KEX names
    r"|(?:sntrup761|mlkem\d+)x25519-sha\d+(?:@openssh\.com)?"
    r"|[\w.-]+@openssh\.com")
# SSH wire key encoding: "ssh-ed25519 AAAA..." (authorized_keys / known_hosts lines).
_WIRE_PREFIX = re.compile(r"(?:sk-)?ssh-(?:ed25519|ed448)(?:-cert-v0\d@openssh\.com)?\s")
# JOSE / COSE values are wire identifiers only where the line is about JOSE (crv/alg/kty/curve or an OKP key type).
_JOSE_VALUE = re.compile(r"Ed25519|Ed448|X25519|X448|EdDSA")
_JOSE_CONTEXT = re.compile(r"\b(?:crv|alg|kty|curve)\b|\bOKP\b")
_QUOTED = re.compile(r"^[rRbBuUfF]{0,2}(\"\"\"|'''|\"|'|`)?(.*?)(\"\"\"|'''|\"|'|`)?$", re.S)


def literal_value(raw: str) -> str:
    """The text of a string literal token (prefix and quotes removed)."""
    return _QUOTED.match(raw.strip()).group(2)


def is_wire_identifier(value: str, line: str = "") -> bool:
    return bool(_WIRE_EXACT.fullmatch(value) or _WIRE_PREFIX.match(value)
                or (_JOSE_VALUE.fullmatch(value) and _JOSE_CONTEXT.search(line)))


def _string_spans(row) -> list[tuple[int, int]]:
    spans, i = [], 0
    while i < len(row):
        if row[i] == "s":
            j = i
            while j < len(row) and row[j] == "s":
                j += 1
            spans.append((i, j)); i = j
        else:
            i += 1
    return spans


def _wire_match(line: str, row, rx) -> bool:
    """Does any match of the rule lie in a string literal whose value is a protocol/algorithm identifier?"""
    if row is None or rx is None:
        return False
    spans = _string_spans(row)
    for m in rx.finditer(line):
        for a, b in spans:
            if a <= m.start() < b and is_wire_identifier(literal_value(line[a:b]), line):
                return True
    return False


def _pq_scopes(lines, cls, syms) -> dict:
    """Per file: the enclosing symbols of lines that use ML-KEM/ML-DSA ("pq"), the enclosing symbols of lines that name
    a hybrid construction ("mark"), and whether the file names one anywhere ("file"). Comments are ignored."""
    pq, mark, any_mark = set(), set(), False
    for r, line in enumerate(lines):
        row = cls[r]
        code = "".join(ch if row[i] != "#" else " " for i, ch in enumerate(line))
        sym = syms[r + 1] if r + 1 < len(syms) else "<module>"
        if PQ_USE.search(code):
            pq.add(sym)
        if HYBRID_MARK.search(code):
            mark.add(sym); any_mark = True
    return {"pq": pq, "mark": mark, "file": any_mark}


def is_already_hybrid(symbol: str, scopes: dict) -> bool:
    """Already hybrid when:
    - the enclosing function (or class body) itself uses ML-KEM/ML-DSA (both halves in one function), or
    - an enclosing class is named after, or names in its body, a hybrid construction
      (`class KexMLKEM768X25519: name = "mlkem768x25519-sha256"`), or
    - at module level (imports, constants), the file names a hybrid construction.
    Mere ML-DSA support elsewhere in the file or class (a sibling method or an alternative scheme) is not hybrid:
    that is classical code next to a post-quantum alternative, and it still needs migration."""
    if not scopes:
        return False
    if symbol == "<module>":
        return scopes["file"]
    if symbol in scopes["pq"]:
        return True
    parts = symbol.split(".")
    ancestors = [".".join(parts[:i]) for i in range(1, len(parts))]
    return any(a in scopes["mark"] or HYBRID_MARK.search(a.rsplit(".", 1)[-1]) for a in ancestors)


def normalize_text(s: str) -> str:
    return " ".join(s.split())


def finding_id(rule_id: str, path: str, symbol: str, text: str, ordinal: int = 0) -> str:
    payload = json.dumps([ID_DOMAIN, rule_id, path.replace("\\", "/"), symbol, normalize_text(text), int(ordinal)],
                         sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return "F1-" + hashlib.sha3_256(payload).hexdigest()[:32]


def is_test_path(path: str) -> bool:
    parts = path.replace("\\", "/").split("/")
    name = parts[-1]
    return ("tests" in parts[:-1] or "test" in parts[:-1] or name.startswith("test_")
            or name.endswith(("_test.py", "_test.go")))


# ------------------------------------------------------------------ lexing: per-char class c(ode) #(comment) s(tring)

C_LIKE = {"Go", "Rust", "TypeScript", "JavaScript", "Java", "C++", "C", "C/C++ header", "C#"}


def _mark(cls, start, end, ch):
    (sr, sc), (er, ec) = start, end
    for r in range(sr, er + 1):
        if r - 1 >= len(cls):
            break
        row = cls[r - 1]
        a = sc if r == sr else 0
        b = ec if r == er else len(row)
        for i in range(a, min(b, len(row))):
            row[i] = ch


def _classify_python(text: str, lines: list[str]):
    cls = [["c"] * len(l) for l in lines]
    try:
        toks = list(tokenize.generate_tokens(io.StringIO(text).readline))
        tree = ast.parse(text)
    except (SyntaxError, tokenize.TokenError, ValueError):
        return None
    string_types = {tokenize.STRING} | {getattr(tokenize, n) for n in ("FSTRING_MIDDLE",) if hasattr(tokenize, n)}
    for t in toks:
        if t.type == tokenize.COMMENT:
            _mark(cls, t.start, t.end, "#")
        elif t.type in string_types:
            _mark(cls, t.start, t.end, "s")
    for node in ast.walk(tree):  # bare string statements (docstrings) are comments
        if isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            _mark(cls, (node.lineno, node.col_offset), (node.end_lineno, node.end_col_offset), "#")
    return cls


def _classify_c_like(text: str, lines: list[str], language: str):
    cls = [["c"] * len(l) for l in lines]
    quotes = {'"'} | ({"`"} if language in ("Go", "JavaScript", "TypeScript") else set()) \
        | ({"'"} if language in ("JavaScript", "TypeScript") else set())
    state, q = "code", ""
    for r, line in enumerate(lines):
        i = 0
        if state == "line":
            state = "code"
        while i < len(line):
            ch, nxt = line[i], line[i + 1:i + 2]
            if state == "code":
                if ch == "/" and nxt == "/":
                    for j in range(i, len(line)):
                        cls[r][j] = "#"
                    break
                if ch == "/" and nxt == "*":
                    state = "block"; cls[r][i] = cls[r][i + 1] = "#"; i += 2; continue
                if ch in quotes:
                    state, q = "str", ch; cls[r][i] = "s"; i += 1; continue
                i += 1; continue
            if state == "block":
                cls[r][i] = "#"
                if ch == "*" and nxt == "/":
                    cls[r][i + 1] = "#"; state = "code"; i += 2; continue
                i += 1; continue
            # string
            cls[r][i] = "s"
            if ch == "\\" and q != "`":
                if i + 1 < len(line):
                    cls[r][i + 1] = "s"
                i += 2; continue
            if ch == q:
                state = "code"
            i += 1
        if state == "str" and q != "`":
            state = "code"  # unterminated ordinary string: do not carry over lines
    if language == "Go":  # an import path is a module binding, i.e. code, not a string literal
        in_block = False
        for r, line in enumerate(lines):
            head = line.strip()
            is_import = in_block or head.startswith("import ")
            if head.startswith("import ("):
                in_block = True
            elif in_block and head.startswith(")"):
                in_block = False
            if is_import:
                cls[r] = ["c" if ch == "s" else ch for ch in cls[r]]
    return cls


def classify(text: str, language: str):
    """Per-line lists of 'c' / '#' / 's', or None if the language cannot be lexed."""
    lines = text.splitlines()
    if language == "Python":
        return _classify_python(text, lines)
    if language in C_LIKE:
        return _classify_c_like(text, lines, language)
    return None


# ------------------------------------------------------------------ enclosing symbol per line

def _symbols_python(text: str, n: int):
    syms = ["<module>"] * (n + 2)
    try:
        tree = ast.parse(text)
    except (SyntaxError, ValueError):
        return None

    def visit(node, prefix):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                name = f"{prefix}.{child.name}" if prefix else child.name
                start = min([child.lineno] + [d.lineno for d in child.decorator_list])
                for ln in range(start, (child.end_lineno or child.lineno) + 1):
                    if ln < len(syms):
                        syms[ln] = name
                visit(child, name)
            else:
                visit(child, prefix)

    visit(tree, "")
    return syms


_KEYWORDS = {"if", "for", "while", "switch", "catch", "return", "else", "do", "try", "match", "loop", "unsafe",
             "function", "new", "sizeof", "synchronized", "using", "lock", "foreach", "elif"}
_DECL = {
    "Go": [re.compile(r"\bfunc\s+(?:\(\s*\w*\s*\*?\s*(\w+)[^)]*\)\s*)?(\w+)\s*[\[(]"),
           re.compile(r"\btype\s+(\w+)\s+(?:struct|interface)\b")],
    "Rust": [re.compile(r"\bimpl\b(?:\s*<[^>]*>)?\s+(?:[\w:<>, ]+\s+for\s+)?([\w:]+)"),
             re.compile(r"\b(?:fn|trait|mod)\s+(\w+)")],
    "_default": [re.compile(r"\b(?:class|interface|struct|enum|namespace|function)\s*\*?\s+(\w+)"),
                 re.compile(r"(\w+)\s*\([^;{}]*\)\s*(?::\s*[\w<>\[\], |.]+\s*)?(?:throws [\w., ]+)?\s*\{")],
}


def _symbols_c_like(lines, cls, language):
    decls = _DECL.get(language, _DECL["_default"])
    stack, depth, pending = [], 0, None
    out = ["<module>"] * (len(lines) + 2)
    for r, line in enumerate(lines):
        code = "".join(ch if cls[r][i] == "c" else " " for i, ch in enumerate(line))
        start_sym = ".".join(s for s, _ in stack) or "<module>"
        pushed = None
        for rx in decls:
            m = rx.search(code)
            if m:
                groups = [g for g in m.groups() if g]
                name = ".".join(groups) if language == "Go" else (groups[-1] if groups else None)
                if name and name not in _KEYWORDS:
                    pending = name
                    break
        for ch in code:
            if ch == "{":
                depth += 1
                if pending:
                    stack.append((pending, depth)); pushed = pending; pending = None
            elif ch == "}":
                if stack and stack[-1][1] == depth:
                    stack.pop()
                depth = max(0, depth - 1)
            elif ch == ";":
                pending = None
        out[r + 1] = ".".join(s for s, _ in stack) if pushed else start_sym
        if pushed and not stack:
            out[r + 1] = pushed
    return out


def enclosing_symbols(text: str, language: str, cls=None):
    lines = text.splitlines()
    if language == "Python":
        return _symbols_python(text, len(lines)) or ["<module>"] * (len(lines) + 2)
    if language in C_LIKE and cls is not None:
        return _symbols_c_like(lines, cls, language)
    return ["<module>"] * (len(lines) + 2)


# ------------------------------------------------------------------ annotate an inventory's findings

def _line_evidence(f, line, row, rx):
    if f.get("source") == "ast":
        return ["ast_call_resolved", "code", "syntactic_match"], []
    if row is None:
        return ["syntactic_match"], ["unlexed"]
    kinds = {row[m.start()] if m.start() < len(row) else "c" for m in rx.finditer(line)} if rx else {"c"}
    if "c" in kinds or not kinds:
        return ["code", "syntactic_match"], []
    if "s" in kinds:
        return ["syntactic_match"], ["string_literal"]
    return ["syntactic_match"], ["comment"]


def annotate(root: str, findings: list, rule_regex: dict) -> list:
    """Add id, symbol, evidence, context_flags to each finding (in place). Detection is unchanged."""
    from .rules import LANGUAGES
    by_file: dict[str, list] = {}
    for f in findings:
        by_file.setdefault(f["file"], []).append(f)
    for rel, fs in by_file.items():
        language = fs[0].get("language") or LANGUAGES.get(os.path.splitext(rel)[1].lower(), "")
        try:
            with open(os.path.join(root, rel), encoding="utf-8", errors="ignore") as fh:
                text = fh.read()
        except OSError:
            text = ""
        lines = text.splitlines()
        cls = classify(text, language)
        syms = enclosing_symbols(text, language, cls)
        pq = _pq_scopes(lines, cls, syms) if cls is not None else {}
        seen: dict[tuple, int] = {}
        for f in sorted(fs, key=lambda x: (x["line"], x["rule"], x.get("source", ""))):
            ln = f["line"]
            line = lines[ln - 1] if 0 < ln <= len(lines) else f.get("snippet", "")
            row = cls[ln - 1] if cls is not None and 0 < ln <= len(cls) else None
            code_part = "".join(ch for i, ch in enumerate(line) if row is None or row[i] != "#")
            text_key = normalize_text(code_part) or normalize_text(line)
            symbol = syms[ln] if ln < len(syms) else "<module>"
            path = rel.replace("\\", "/")
            key = (f["rule"], path, symbol, text_key)
            ordinal = seen.get(key, 0); seen[key] = ordinal + 1
            evidence, flags = _line_evidence(f, line, row, rule_regex.get(f["rule"]))
            if is_test_path(path):
                flags = flags + ["test"]
            if f["rule"] in HYBRID_RULES and "comment" not in flags and is_already_hybrid(symbol, pq):
                flags = flags + ["already_hybrid"]
            if _wire_match(line, row, rule_regex.get(f["rule"])):
                flags = flags + ["wire_identifier"]
            f["id"] = finding_id(f["rule"], path, symbol, text_key, ordinal)
            f["symbol"] = symbol
            f["matched_text"] = text_key
            f["evidence"] = evidence
            f["context_flags"] = sorted(flags)
    return findings
