"""Rollout shape check (spec section 4): HOLD a staged patch that does not route its signatures through the helper.

A staged patch must keep every signature decision inside the vendored `aegis_pqc_rollout.py`, so that advancing the
rollout stays configuration only. Run beside `wire_contract.py` on the pristine and patched trees (Python only), it
reports, deterministically:
  1. "helper missing or modified": the installed helper is absent or differs from the shipped source;
  2. "missing helper sign call" / "missing helper verify call": a function that held a migrated finding and a
     classical `.sign(` (`.verify(`) in the pristine tree has no helper `sign` (`verify`) call in the patched tree;
  3. "PQC call outside a helper callable": a PQC sign/verify call (`wire_contract.PQC_NAME` on the call name) that is
     not inside a lambda, nested def, or module/class function passed as the `sign_pqc`/`verify_pqc` argument of a
     helper call, so it would bypass the mode (sites already present in the pristine file are not reported);
  4. "mode is not a helper mode() call": the `mode` argument of a helper `sign`/`verify` call is anything other than
     a helper `mode()` call, or a local name whose every assignment in that function is one;
  5. "helper shadowed": a changed or added file rebinds the module-level name `aegis_pqc_rollout` to something other
     than the helper (assignment, def/class, `import x as aegis_pqc_rollout`), writes a `sys.modules` key that
     contains it, or calls `setattr`/`*.setattr` with it as the attribute name (or a dotted segment of a string);
  6. "rollout setting written": a non-test file writes an environment key that contains `AEGIS_PQC_` (a string
     constant, f-strings included, or a helper constant such as `rollout.SETTING`), which would pin the mode in code:
     `environ[k] = v` (also augmented/annotated and tuple targets), `del environ[k]`, `environ |= {...}`,
     `environ = {...}`, `environ.setdefault/update/pop/__setitem__/__delitem__(...)` (keyword names of `update`
     included) and `putenv`/`unsetenv`. `environ` is any dotted name ending in `environ` or a
     `from os import environ [as X]` alias; `putenv`/`unsetenv` match by call name or `from os import` alias.

Rules 3-6 look only at Python files the patch changed or added, minus the helper itself; rules 3, 4 and 6 also skip
test files. Helper references resolve through `import aegis_pqc_rollout [as X]`, `import pkg.aegis_pqc_rollout`,
`from <pkg or .> import aegis_pqc_rollout [as X]` and `from <...>aegis_pqc_rollout import sign [as s], verify, mode`.

Slot-passed defs resolve lexically (`_Scopes`): a bare name to the def bound in the nearest enclosing function
scope or at module level, `self.m`/`cls.m` to the enclosing class (or a same-module base class), `ClassName.m` to
that class. A function never vouches for its own body, and a direct call to a slot-passed def made outside an
allowed callable is itself a problem (rule 3).

As conservative as `wire_contract.py`: what it cannot see is unchecked, never a problem. Not checked:
  - unparsable files; a migrated function renamed or removed by the patch; star imports of the helper;
  - variables or aliases holding a PQC function or object (`s = ml_dsa_65.sign`, module-level aliases,
    `self.k = ml_dsa_65`), so calls through them are not seen as PQC calls;
  - the oqs object API (`sig = oqs.Signature(...); sig.sign(p)`): the call name carries no PQC name;
  - `functools.partial` beyond its first argument when passed in a slot, and partial objects bound to names;
  - helper callables passed through containers or variables; dynamic names (`getattr` by string, f-strings,
    `importlib`); a `global aegis_pqc_rollout` rebinding inside a function; helper calls at module level (rule 4);
  - rule 6: `environ` held in a variable (`e = os.environ; e[k] = v`), keys built from variables or concatenation
    of non-constant parts, `os.environb`, and writes made by subprocesses or other libraries."""
from __future__ import annotations

import ast
import os
import re
from dataclasses import dataclass, field

from .. import rollout_helper
from ..data import aegis_pqc_rollout as _helper_module
from ..findings import is_test_path
from . import wire_contract

STEM = os.path.splitext(rollout_helper.FILENAME)[0]
PQC_SLOT = {"sign": (3, "sign_pqc"), "verify": (4, "verify_pqc")}  # positional index, keyword name
MISSING, SHADOWED = "helper missing or modified", "helper shadowed"
_OP = re.compile(r"(^|_)(sign|verify)(_|$)", re.I)  # call names that sign or verify
OUTSIDE, BAD_MODE = "PQC call outside a helper callable", "mode is not a helper mode() call"
SETTING_WRITTEN, ENV_PREFIX = "rollout setting written", "AEGIS_PQC_"
_ENV_METHODS = {"setdefault", "update", "pop", "__setitem__", "__delitem__"}


@dataclass(frozen=True)
class ShapeProblem:
    file: str
    function: str
    line: int
    reason: str

    def describe(self) -> str:
        where = f"{self.file}:{self.line} {self.function}()" if self.function else f"{self.file}:{self.line}"
        return f"{self.reason} at {where}"


@dataclass(frozen=True)
class HelperRefs:
    """How one module refers to the helper. `modules`: local names bound to the helper module itself.
    `functions`: local name -> helper function name, from `from ...aegis_pqc_rollout import sign as s`.
    Frozen but not hashable (the dict field): do not put it in a set or use it as a key."""
    modules: frozenset[str] = frozenset()
    functions: dict[str, str] = field(default_factory=dict)


def helper_aliases(tree: ast.Module) -> HelperRefs:
    """Helper references bound anywhere in `tree` (module level, `try:` blocks and function-local imports)."""
    modules, functions = set(), {}
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                if a.asname and a.name.split(".")[-1] == STEM:
                    modules.add(a.asname)
                elif not a.asname and a.name == STEM:
                    modules.add(STEM)   # `import pkg.aegis_pqc_rollout` binds `pkg`: see helper_target
        elif isinstance(n, ast.ImportFrom):
            if (n.module or "").split(".")[-1] == STEM:
                for a in n.names:
                    if a.name != "*":
                        functions[a.asname or a.name] = a.name
            else:
                for a in n.names:
                    if a.name == STEM:
                        modules.add(a.asname or a.name)
    return HelperRefs(frozenset(modules), functions)


def functions_at(src: str, lines) -> set[str]:
    """Qualnames (`Class.method`, `func`, as in wire_contract) of the module/class-level functions enclosing the
    given 1-based lines; a nested def counts as its outer function, a module-level line is skipped."""
    try:
        funcs = wire_contract._Module(ast.parse(src)).funcs
    except SyntaxError:
        return set()
    return {q for q, fn in funcs.items() for ln in lines if fn.lineno <= ln <= (fn.end_lineno or fn.lineno)}


def check(pre: str, tree: str, helper_rel: str, migrated: dict[str, set[str]]) -> list[ShapeProblem]:
    """Every rollout shape problem of the patched `tree` against the pristine `pre`. `migrated` maps each file to
    the qualnames of the functions that held a migrated finding in the pristine tree."""
    out = []
    if not rollout_helper.intact(tree, helper_rel):
        out.append(ShapeProblem(helper_rel, "", 0, MISSING))
    for rel, names in sorted(migrated.items()):
        out += _missing_calls(pre, tree, rel, names)
    helper = os.path.normpath(helper_rel)
    for rel in wire_contract._changed_py(pre, tree):
        if os.path.normpath(rel) == helper:
            continue
        after = _parse(os.path.join(tree, rel))
        if after is None:
            continue
        rel = rel.replace(os.sep, "/")
        out += _shadowing(after, rel)
        if not is_test_path(rel):
            out += _calls(after, _parse(os.path.join(pre, rel)), rel)
            out += _env_writes(after, rel)
    return sorted(set(out), key=lambda p: (p.file, p.line, p.function, p.reason))


def hold_reason(problems: list[ShapeProblem]) -> str:
    return "rollout shape: " + "; ".join(p.describe() for p in problems)


# ---- rule 2
def _missing_calls(pre, tree, rel, names) -> list[ShapeProblem]:
    before, after = _parse(os.path.join(pre, rel)), _parse(os.path.join(tree, rel))
    if before is None or after is None:
        return []
    old, new = wire_contract._Module(before), wire_contract._Module(after)
    refs = helper_aliases(after)
    out = []
    for q in sorted(names):
        if q not in old.funcs or q not in new.funcs:
            continue
        had = {c.func.attr for c in _call_nodes(old.funcs[q]) if isinstance(c.func, ast.Attribute)
               and c.func.attr in PQC_SLOT and not _pqc_ref(c.func.value, old.pqc_imports, HelperRefs())}
        has = {helper_target(c, refs) for c in _call_nodes(new.funcs[q])}
        for op in sorted(had - has):
            out.append(ShapeProblem(rel, q, new.funcs[q].lineno, f"missing helper {op} call"))
    return out


# ---- rules 3 and 4
def _calls(after: ast.Module, before: ast.Module | None, rel: str) -> list[ShapeProblem]:
    refs = helper_aliases(after)
    mod = wire_contract._Module(after)
    seen = _baseline(before)
    out = [ShapeProblem(rel, q, ln, OUTSIDE) for q, ln, key in _unwrapped(after, mod, refs) if key not in seen]
    for q, fn in mod.funcs.items():
        for c in _call_nodes(fn):
            if helper_target(c, refs) in PQC_SLOT:
                m = c.args[0] if c.args else next((k.value for k in c.keywords if k.arg == "mode"), None)
                if m is None or isinstance(m, ast.Starred):
                    continue   # no visible mode argument: unchecked
                if not _is_mode(m, fn, refs):
                    out.append(ShapeProblem(rel, q, c.lineno, BAD_MODE))
    return out


def _baseline(before: ast.Module | None) -> set:
    if before is None:
        return set()
    return {key for _, _, key in _unwrapped(before, wire_contract._Module(before), helper_aliases(before))}


def _unwrapped(tree: ast.Module, mod, refs: HelperRefs):
    """(qualname, line, (qualname, callee text)) of each PQC sign/verify call outside an allowed callable, and of
    each direct call to a slot-passed def made outside an allowed callable (it would bypass the mode too)."""
    scopes = _Scopes(tree)
    allowed, raw = set(), []
    for c in _call_nodes(tree):
        op = helper_target(c, refs)
        if op not in PQC_SLOT:
            continue
        idx, kw = PQC_SLOT[op]
        arg = c.args[idx] if len(c.args) > idx else next((k.value for k in c.keywords if k.arg == kw), None)
        fn = next((a for a in scopes.ancestors(c) if isinstance(a, (ast.Lambda, *_Scopes._DEFS))), None)
        for leaf in _slot_leaves(arg, fn if not isinstance(fn, ast.Lambda) else None):
            wrapped = isinstance(leaf, ast.Call) and _last(leaf.func) == "partial" and bool(leaf.args)
            if wrapped:   # a partial is a callable the helper invokes: its function is not a bare reference
                leaf = leaf.args[0]
            if isinstance(leaf, ast.Lambda):
                allowed.add(leaf)
                continue
            enclosing = set(scopes.ancestors(c))   # a function never vouches for its own body
            defs = [d for d in scopes.resolve(leaf, c) if d not in enclosing]
            allowed.update(defs)
            if not defs and not wrapped and _raw_pqc_ref(leaf, mod.pqc_imports):
                raw.append((c.lineno, leaf))
    owner = {id(fn): q for q, fn in mod.funcs.items()}
    for ln, leaf in raw:   # a bare PQC function in the slot: wrong signature, and not wrapped by the patch
        q = next((q for q, fn in mod.funcs.items() if fn.lineno <= ln <= (fn.end_lineno or fn.lineno)), "")
        yield q, ln, (q, ast.unparse(leaf))

    def visit(node, q, ok):
        for child in ast.iter_child_nodes(node):
            cq = owner.get(id(child), q)
            cok = ok or child in allowed
            if isinstance(child, ast.Call) and not cok and (
                    _is_pqc_call(child, mod.pqc_imports, refs) or any(d in allowed for d in _callees(child, scopes))):
                yield q, child.lineno, (q, ast.unparse(child.func))
            yield from visit(child, cq, cok)
    yield from visit(tree, "", False)


def _callees(call: ast.Call, scopes) -> list:
    """The defs a call can reach: its callee resolved lexically, and, for a local name of the enclosing def, the defs of
    every value bound to it (as `_slot_leaves` resolves a slot), so a call through `v = self._m` is a call to `_m`."""
    out = list(scopes.resolve(call.func, call))
    if isinstance(call.func, ast.Name):
        fn = next((a for a in scopes.ancestors(call) if isinstance(a, (ast.Lambda, *_Scopes._DEFS))), None)
        if fn is not None and not isinstance(fn, ast.Lambda):
            for leaf in _slot_leaves(call.func, fn):
                if leaf is not call.func:
                    out.extend(scopes.resolve(leaf, call))
    return out


def _slot_leaves(arg, fn=None, seen=frozenset()):
    """The callables a PQC slot argument can be: a conditional expression contributes its branches (nested ones
    too), the literal None (no key) contributes nothing, and a local name of the enclosing def `fn` contributes the
    leaves of every value bound to it, when each binding is a plain assignment (`_local_values`). Any other name
    stays a leaf, unresolved as before."""
    if arg is None or (isinstance(arg, ast.Constant) and arg.value is None):
        return []
    if isinstance(arg, ast.IfExp):
        return _slot_leaves(arg.body, fn, seen) + _slot_leaves(arg.orelse, fn, seen)
    if isinstance(arg, ast.Name) and fn is not None and arg.id not in seen:
        values = _local_values(arg.id, fn)
        if values is not None:
            return [leaf for v in values for leaf in _slot_leaves(v, fn, seen | {arg.id})]
    return [arg]


def _local_values(name: str, fn) -> list | None:
    """Every value assigned to local `name` anywhere in `fn` (nested scopes included, which only over-approximates),
    or None when the name is a parameter, is never assigned, or has any binding other than `name = value` /
    `name: T = value`: augmented, walrus, unpacking, loop/with/except/import targets, del, global/nonlocal, or a
    def/class of that name. None leaves the name unresolved, exactly as before this rule."""
    a = fn.args
    if name in {x.arg for x in a.posonlyargs + a.args + a.kwonlyargs + [a.vararg, a.kwarg] if x}:
        return None
    values = []
    for n in ast.walk(fn):
        if n is fn:
            continue
        if isinstance(n, ast.Assign):
            for t in n.targets:
                if isinstance(t, ast.Name) and t.id == name:
                    values.append(n.value)
                elif name in wire_contract._target_names(t):
                    return None
        elif isinstance(n, ast.AnnAssign):
            if isinstance(n.target, ast.Name) and n.target.id == name and n.value is not None:
                values.append(n.value)
        elif isinstance(n, (ast.AugAssign, ast.NamedExpr, ast.For, ast.AsyncFor, ast.comprehension, ast.Delete)):
            tgts = n.targets if isinstance(n, ast.Delete) else [n.target]
            if any(name in wire_contract._target_names(t) for t in tgts):
                return None
        elif isinstance(n, (ast.With, ast.AsyncWith)):
            if any(i.optional_vars is not None and name in wire_contract._target_names(i.optional_vars) for i in n.items):
                return None
        elif isinstance(n, (ast.Global, ast.Nonlocal)) and name in n.names:
            return None
        elif isinstance(n, ast.ExceptHandler) and n.name == name:
            return None
        elif isinstance(n, (ast.Import, ast.ImportFrom)) and any((x.asname or x.name.split(".")[0]) == name for x in n.names):
            return None
        elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.name == name:
            return None
        elif isinstance(n, ast.MatchAs | ast.MatchStar) and n.name == name:
            return None
    return values or None


def _raw_pqc_ref(node, pqc_imports) -> bool:
    """`ml_dsa_65.verify` / an imported PQC function name used as a value."""
    root = node.value if isinstance(node, ast.Attribute) else node
    return isinstance(root, ast.Name) and root.id in pqc_imports


class _Scopes:
    """Lexical resolution of a callable reference to the defs it can mean, within one module:
    a bare name -> the def bound in the nearest enclosing function scope, else at module level (class bodies are
    skipped, as in Python); `self.m` / `cls.m` -> method m of the enclosing class (or of a same-module base class);
    `ClassName.m` -> method m of that class. Anything else resolves to nothing."""
    _DEFS = (ast.FunctionDef, ast.AsyncFunctionDef)

    def __init__(self, tree: ast.Module):
        self.tree = tree
        self.parent = {id(c): n for n in ast.walk(tree) for c in ast.iter_child_nodes(n)}
        self.classes: dict[str, list] = {}
        for n in ast.walk(tree):
            if isinstance(n, ast.ClassDef):
                self.classes.setdefault(n.name, []).append(n)

    def ancestors(self, node):
        while (node := self.parent.get(id(node))) is not None:
            yield node

    def resolve(self, ref, site) -> list:
        if isinstance(ref, ast.Name):
            for scope in self.ancestors(site):
                if isinstance(scope, ast.ClassDef):
                    continue
                if isinstance(scope, self._DEFS + (ast.Module,)) and (d := self._bound(scope, ref.id)):
                    return [d]
            return []
        if isinstance(ref, ast.Attribute) and isinstance(ref.value, ast.Name):
            if ref.value.id in ("self", "cls"):
                cls = next((a for a in self.ancestors(site) if isinstance(a, ast.ClassDef)), None)
                return self._method(cls, ref.attr, set()) if cls is not None else []
            return [d for c in self.classes.get(ref.value.id, ()) for d in self._method(c, ref.attr, set())]
        return []

    def _bound(self, scope, name):
        """The last def named `name` bound directly in `scope` (if/try/with/for blocks included, nested defs not)."""
        found, stack = None, list(scope.body)
        while stack:
            n = stack.pop(0)
            if isinstance(n, self._DEFS):
                if n.name == name and (found is None or n.lineno > found.lineno):
                    found = n
            elif not isinstance(n, (ast.ClassDef, ast.Lambda)):
                for f in ("body", "orelse", "finalbody", "handlers"):
                    stack += [s for s in getattr(n, f, ()) if isinstance(s, (ast.stmt, ast.ExceptHandler))]
        return found

    def _method(self, cls, name, seen) -> list:
        if id(cls) in seen:
            return []
        seen.add(id(cls))
        d = self._bound(cls, name)
        if d is not None:
            return [d]
        return [m for b in cls.bases if isinstance(b, ast.Name) for c in self.classes.get(b.id, ())
                for m in self._method(c, name, seen)]


def _is_pqc_call(c: ast.Call, pqc_imports, refs: HelperRefs) -> bool:
    name = _last(c.func)
    if name is None or helper_target(c, refs) is not None:
        return False
    if not _OP.search(name):
        return False
    return _pqc_ref(c.func, pqc_imports, refs)


def _pqc_ref(node, pqc_imports, refs: HelperRefs) -> bool:
    """A name in `node` matches PQC_NAME or is a PQC import; helper names (which contain "pqc") never count."""
    helper = refs.modules | set(refs.functions) | {STEM}
    for sub in ast.walk(node):
        name = sub.id if isinstance(sub, ast.Name) else sub.attr if isinstance(sub, ast.Attribute) else None
        if name and name not in helper and (name in pqc_imports or wire_contract.PQC_NAME.search(name)):
            return True
    return False


def _is_mode(node, fn, refs: HelperRefs) -> bool:
    if isinstance(node, ast.Call):
        return helper_target(node, refs) == "mode" and not node.args and not node.keywords
    if not isinstance(node, ast.Name):
        return False
    a = fn.args
    if node.id in {x.arg for x in a.posonlyargs + a.args + a.kwonlyargs + [a.vararg, a.kwarg] if x}:
        return False
    values = []
    for n in ast.walk(fn):
        if isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.NamedExpr)):
            targets = n.targets if isinstance(n, ast.Assign) else [n.target]
            if any(node.id in wire_contract._target_names(t) for t in targets):
                values.append(None if isinstance(n, ast.AugAssign) else n.value)
        elif isinstance(n, (ast.For, ast.AsyncFor, ast.With, ast.AsyncWith, ast.comprehension)):
            tgts = [n.target] if hasattr(n, "target") else [i.optional_vars for i in n.items if i.optional_vars]
            if any(node.id in wire_contract._target_names(t) for t in tgts):
                values.append(None)
    return bool(values) and all(isinstance(v, ast.Call) and _is_mode(v, fn, refs) for v in values)


# ---- rule 5
def _shadowing(tree: ast.Module, rel: str) -> list[ShapeProblem]:
    out = []

    def flag(n):
        out.append(ShapeProblem(rel, "", n.lineno, SHADOWED))

    for n in _module_level(tree):
        if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)) and n.name == STEM:
            flag(n)
        elif isinstance(n, ast.Import) and any(a.asname == STEM and a.name.split(".")[-1] != STEM for a in n.names):
            flag(n)
        elif isinstance(n, ast.ImportFrom) and any(a.asname == STEM and a.name != STEM for a in n.names):
            flag(n)
        elif isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign)) and any(
                STEM in wire_contract._target_names(t) for t in (n.targets if isinstance(n, ast.Assign) else [n.target])):
            flag(n)
    for n in ast.walk(tree):
        if isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign)):
            for t in n.targets if isinstance(n, ast.Assign) else [n.target]:
                if isinstance(t, ast.Attribute) and t.attr == STEM:
                    flag(n)
                elif isinstance(t, ast.Subscript) and _is_sys_modules(t.value) and _mentions(t.slice):
                    flag(n)
        elif isinstance(n, ast.Call) and isinstance(n.func, (ast.Attribute, ast.Name)):
            name = _last(n.func)
            if name == "setattr" and any(_names_stem(a) for a in n.args):
                flag(n)
            elif isinstance(n.func, ast.Attribute) and _is_sys_modules(n.func.value) and \
                    any(_mentions(a) for a in list(n.args) + [k.value for k in n.keywords]):
                flag(n)
    return out


# ---- rule 6
def _env_writes(tree: ast.Module, rel: str) -> list[ShapeProblem]:
    refs = helper_aliases(tree)
    env, setters = {"environ"}, {"putenv", "unsetenv"}
    for n in ast.walk(tree):
        if isinstance(n, ast.ImportFrom) and n.module == "os":
            for a in n.names:
                (env if a.name == "environ" else setters if a.name in ("putenv", "unsetenv") else set()).add(
                    a.asname or a.name)

    def is_env(node) -> bool:
        d = wire_contract._dotted(node)
        return d is not None and (d in env or d.endswith(".environ"))

    def keyed(*nodes) -> bool:
        return any(_rollout_key(x, refs) for x in nodes if x is not None)

    out = []
    for n in ast.walk(tree):
        hit = False
        if isinstance(n, (ast.Assign, ast.AnnAssign, ast.AugAssign, ast.Delete)):
            for t in n.targets if isinstance(n, (ast.Assign, ast.Delete)) else [n.target]:
                for sub in ast.walk(t):
                    if isinstance(sub, ast.Subscript) and is_env(sub.value) and keyed(sub.slice):
                        hit = True
                if is_env(t) and not isinstance(n, ast.Delete) and keyed(n.value):
                    hit = True   # environ |= {...} / environ = {...}
        elif isinstance(n, ast.Call):
            f = n.func
            args = list(n.args) + [k.value for k in n.keywords]
            if isinstance(f, ast.Attribute) and f.attr in _ENV_METHODS and is_env(f.value):
                hit = keyed(*args) or any(k.arg and ENV_PREFIX in k.arg for k in n.keywords)
            elif _last(f) in setters or (isinstance(f, ast.Attribute) and f.attr in ("putenv", "unsetenv")):
                hit = keyed(*args)
        if hit:
            out.append(ShapeProblem(rel, "", n.lineno, SETTING_WRITTEN))
    return out


def _rollout_key(node, refs: HelperRefs) -> bool:
    """A string constant containing AEGIS_PQC_, or a helper constant whose value does (`rollout.SETTING`)."""
    for sub in ast.walk(node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str) and ENV_PREFIX in sub.value:
            return True
        name = None
        if isinstance(sub, ast.Attribute):
            base = wire_contract._dotted(sub.value)
            if base is not None and (base in refs.modules or base.split(".")[-1] == STEM):
                name = sub.attr
        elif isinstance(sub, ast.Name):
            name = refs.functions.get(sub.id)
        value = getattr(_helper_module, name, None) if name else None
        if isinstance(value, str) and ENV_PREFIX in value:
            return True
    return False


def _module_level(tree: ast.Module):
    """Statements that run in module scope: the body and nested if/try/with/for blocks, not defs or classes."""
    stack = list(tree.body)
    while stack:
        n = stack.pop()
        yield n
        if not isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for name in ("body", "orelse", "finalbody", "handlers"):
                stack += [s for s in getattr(n, name, ()) if isinstance(s, (ast.stmt, ast.ExceptHandler))]
            stack += [s for case in getattr(n, "cases", ()) for s in case.body]


def _is_sys_modules(node) -> bool:
    return wire_contract._dotted(node) in ("sys.modules", "modules")


def _mentions(node) -> bool:
    return any(isinstance(s, ast.Constant) and isinstance(s.value, str) and STEM in s.value for s in ast.walk(node))


def _names_stem(node) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str) and STEM in node.value.split(".")


# ---- shared
def helper_target(c: ast.Call, refs: HelperRefs) -> str | None:
    """The helper function a call reaches (`sign`, `verify`, `mode`, ...), or None."""
    f = c.func
    if isinstance(f, ast.Name):
        return refs.functions.get(f.id)
    if isinstance(f, ast.Attribute):
        base = wire_contract._dotted(f.value)
        if base is not None and (base in refs.modules or base.split(".")[-1] == STEM):
            return f.attr
    return None


def _call_nodes(node):
    return [n for n in ast.walk(node) if isinstance(n, ast.Call)]


def _last(node) -> str | None:
    return node.id if isinstance(node, ast.Name) else node.attr if isinstance(node, ast.Attribute) else None


def _parse(path: str) -> ast.Module | None:
    src = wire_contract._read(path)
    if src is None:
        return None
    try:
        return ast.parse(src)
    except SyntaxError:
        return None
