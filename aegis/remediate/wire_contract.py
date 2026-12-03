"""Wire-contract check: HOLD a "side-channel hybrid" patch for human review (qualification finding B, 2026-12-02).

A side-channel hybrid keeps the original signature field byte-for-byte classical (`sig`, `X-Signature`), puts the
ML-DSA signature into a NEW sibling field or header, and requires both inside the service's own verify. Tests, the
mutation gate and the post-patch re-scan all pass it, yet any external verifier that reads only the original
field stays classical-only. This check compares the pristine and the patched tree, deterministically, and reports
every site where, inside one function:
  - a field/header key that the function already emitted before the patch, and whose value came from a classical
    `.sign(...)`, is still fed by classical signatures only, and
  - a key the function did not emit before the patch is fed by a PQC signature.

How it works (Python only): per function, a flow-insensitive intra-function taint pass labels every expression
with the signature sources it depends on ("classical", "pqc"), following local names, `self.x` attributes and
helper functions/methods defined in the same module (their return values). Emission sites are dict literals,
`dict(k=v)` calls and `name[KEY] = value` stores; a key is a string literal or a module/class-level string constant.

Out of reach (not checked, never a HOLD from here): Go, Rust and TypeScript; payloads assembled across modules or
across functions other than through a same-module helper's return value; `.update()`, `setdefault`, `**kwargs`
merges; tuples, dataclasses, protobuf or other non-dict carriers; a classical field that is renamed while a PQC
field is added; a function renamed by the patch; signing APIs not named `.sign` (e.g. `jwt.encode`)."""
from __future__ import annotations

import ast
import os
import re
from dataclasses import dataclass

PQC_NAME = re.compile(r"ml_?dsa|mldsa|dilithium|slh_?dsa|sphincs|falcon|oqs|pqcrypto|(^|_)pqc?(_|$)|(^|_)ml(_|$)",
                      re.I)
CLASSICAL, PQC = "classical", "pqc"
SKIP_DIRS = {".git", "__pycache__", ".venv", "node_modules", "target", ".aegis"}


@dataclass(frozen=True)
class SideChannel:
    file: str
    function: str
    line: int
    classical_field: str
    pqc_field: str

    def describe(self) -> str:
        return (f"{self.file}:{self.line} {self.function}() still emits '{self.classical_field}' with a "
                f"classical-only signature and adds the PQC signature in new field '{self.pqc_field}'")


def check(before_root: str, after_root: str) -> list[SideChannel]:
    """Side-channel hybrid sites in every Python file the patch changed (before -> after)."""
    out = []
    for rel in _changed_py(before_root, after_root):
        after_src = _read(os.path.join(after_root, rel))
        if after_src is None:
            continue
        before_src = _read(os.path.join(before_root, rel)) or ""
        out += check_source(before_src, after_src, rel)
    return out


def hold_reason(found: list[SideChannel]) -> str:
    return ("wire contract: " + "; ".join(f.describe() for f in found) + ". A verifier that reads only the original "
            "field stays classical-only: the existing field must carry the hybrid encoding (human review)")


def check_source(before_src: str, after_src: str, rel: str = "<src>") -> list[SideChannel]:
    try:
        after = _Module(ast.parse(after_src))
    except SyntaxError:
        return []
    try:
        before = _Module(ast.parse(before_src)) if before_src else None
    except SyntaxError:
        before = None
    old = before.emissions() if before else {}
    found = []
    for fn, sites in after.emissions().items():
        old_keys = {k: t for site in old.get(fn, ()) for k, (t, _) in site.items()}
        for site in sites:
            for k, (taint, line) in site.items():
                if taint != {CLASSICAL} or CLASSICAL not in old_keys.get(k, set()):
                    continue
                for k2, (t2, _) in site.items():
                    if k2 not in old_keys and PQC in t2:
                        found.append(SideChannel(rel, fn, line, k, k2))
    return sorted(set(found), key=lambda f: (f.file, f.line, f.classical_field, f.pqc_field))


class _Module:
    def __init__(self, tree: ast.Module):
        self.tree = tree
        self.consts: dict[str, str] = {}
        self.pqc_imports: set[str] = set()
        self.funcs: dict[str, ast.AST] = {}       # qualname -> FunctionDef
        self.by_name: dict[str, str] = {}         # bare or method name -> qualname (first wins)
        self._ret: dict[str, set] = {}
        self._collect(tree, "")

    def _collect(self, node, prefix):
        for n in getattr(node, "body", ()):
            if isinstance(n, ast.Assign) and isinstance(n.value, ast.Constant) and isinstance(n.value.value, str):
                for t in n.targets:
                    if isinstance(t, ast.Name):
                        self.consts.setdefault(t.id, n.value.value)
            elif isinstance(n, (ast.Import, ast.ImportFrom)):
                mod = getattr(n, "module", None) or ""
                for a in n.names:
                    if PQC_NAME.search(mod) or PQC_NAME.search(a.name):
                        self.pqc_imports.add((a.asname or a.name).split(".")[0])
            elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                q = prefix + n.name
                self.funcs[q] = n
                self.by_name.setdefault(n.name, q)
            elif isinstance(n, ast.ClassDef):
                self._collect(n, prefix + n.name + ".")

    # ---- taint
    def _is_pqc_ref(self, node) -> bool:
        for sub in ast.walk(node):
            name = sub.id if isinstance(sub, ast.Name) else sub.attr if isinstance(sub, ast.Attribute) else None
            if name and (name in self.pqc_imports or PQC_NAME.search(name)):
                return True
        return False

    def _call_taint(self, call: ast.Call, env, stack) -> set:
        f = call.func
        if isinstance(f, ast.Attribute) and f.attr == "sign":
            return {PQC if self._is_pqc_ref(f.value) else CLASSICAL}
        if isinstance(f, ast.Name) and f.id == "sign" and f.id in self.pqc_imports:
            return {PQC}
        callee = f.attr if isinstance(f, ast.Attribute) and isinstance(f.value, ast.Name) and f.value.id in (
            "self", "cls") else f.id if isinstance(f, ast.Name) else None
        if callee in self.by_name:
            return self.returns(self.by_name[callee], stack)
        return set()

    def taint(self, node, env, stack=()) -> set:
        if node is None:
            return set()
        if isinstance(node, ast.Call):
            t = self._call_taint(node, env, stack)
            for child in [node.func] + list(node.args) + [k.value for k in node.keywords]:
                t |= self.taint(child, env, stack)
            return t
        if isinstance(node, (ast.Name, ast.Attribute)):
            key = _dotted(node)
            t = set(env.get(key, ())) if key else set()
            return t | (self.taint(node.value, env, stack) if isinstance(node, ast.Attribute) else set())
        if isinstance(node, (ast.Lambda, ast.FunctionDef)):
            return set()
        t = set()
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.expr):
                t |= self.taint(child, env, stack)
        return t

    def env(self, fn, stack=()) -> dict:
        env: dict[str, set] = {}
        assigns = [n for n in ast.walk(fn) if isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr))]
        for _ in range(8):  # flow-insensitive fixed point
            changed = False
            for a in assigns:
                targets = a.targets if isinstance(a, ast.Assign) else [a.target]
                t = self.taint(a.value, env, stack)
                if not t:
                    continue
                for tgt in targets:
                    for name in _target_names(tgt):
                        if not t <= env.get(name, set()):
                            env[name] = env.get(name, set()) | t
                            changed = True
            if not changed:
                break
        return env

    def returns(self, q: str, stack=()) -> set:
        if q in self._ret:
            return self._ret[q]
        if q in stack:
            return set()
        fn = self.funcs[q]
        stack = stack + (q,)
        env = self.env(fn, stack)
        t = set()
        for n in ast.walk(fn):
            if isinstance(n, (ast.Return, ast.Yield)) and n.value is not None:
                t |= self.taint(n.value, env, stack)
        self._ret[q] = t
        return t

    # ---- emission sites
    def _key(self, node) -> str | None:
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            return node.value
        if isinstance(node, ast.Name):
            return self.consts.get(node.id)
        if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id in ("self", "cls"):
            return self.consts.get(node.attr)
        return None

    def emissions(self) -> dict[str, list[dict]]:
        """qualname -> [ {key: (taint, line)} per emission site ]."""
        out: dict[str, list[dict]] = {}
        for q, fn in self.funcs.items():
            env = self.env(fn, (q,))
            sites, stores = [], {}
            for n in ast.walk(fn):
                site = {}
                if isinstance(n, ast.Dict):
                    for k, v in zip(n.keys, n.values):
                        if k is not None and (key := self._key(k)) is not None:
                            site[key] = (self.taint(v, env, (q,)), v.lineno)
                elif isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "dict":
                    for kw in n.keywords:
                        if kw.arg:
                            site[kw.arg] = (self.taint(kw.value, env, (q,)), kw.value.lineno)
                elif isinstance(n, ast.Assign):
                    for tgt in n.targets:
                        if isinstance(tgt, ast.Subscript) and (owner := _dotted(tgt.value)) and \
                                (key := self._key(tgt.slice)) is not None:
                            stores.setdefault(owner, {})[key] = (self.taint(n.value, env, (q,)), n.lineno)
                if site:
                    sites.append(site)
            sites += [s for s in stores.values()]
            if sites:
                out[q] = sites
        return out


def _dotted(node) -> str | None:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted(node.value)
        return f"{base}.{node.attr}" if base else None
    return None


def _target_names(tgt):
    if isinstance(tgt, (ast.Tuple, ast.List)):
        for e in tgt.elts:
            yield from _target_names(e)
    elif isinstance(tgt, ast.Starred):
        yield from _target_names(tgt.value)
    elif (d := _dotted(tgt)) is not None:
        yield d


def _read(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8") as f:
            return f.read()
    except (OSError, UnicodeDecodeError):
        return None


def _changed_py(before_root: str, after_root: str) -> list[str]:
    out = []
    for d, dirs, files in os.walk(after_root):
        dirs[:] = sorted(x for x in dirs if x not in SKIP_DIRS)
        for f in sorted(files):
            if not f.endswith(".py"):
                continue
            rel = os.path.relpath(os.path.join(d, f), after_root)
            if _read(os.path.join(after_root, rel)) != _read(os.path.join(before_root, rel)):
                out.append(rel)
    return out
