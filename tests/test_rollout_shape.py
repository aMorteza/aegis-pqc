"""Task 4: rollout shape check (spec section 4): a staged patch routes every signature through the vendored helper."""
import ast
import os
import shutil
import textwrap

import pytest

from aegis import rollout_helper
from aegis import scope as scopes
from aegis.remediate import rollout_shape as rs
from aegis.remediate.orchestrator import Budgets, Orchestrator
from aegis.sandbox import SandboxRunner
from test_remediate import FIX
from test_rollout_install import _Capture

PRISTINE = textwrap.dedent('''
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    class Signer:
        def __init__(self):
            self._sk = Ed25519PrivateKey.generate()
            self._pk = self._sk.public_key()

        def sign(self, payload):
            return self._sk.sign(payload)

        def verify(self, payload, sig):
            try:
                self._pk.verify(sig, payload)
                return True
            except Exception:
                return False
''')

STAGED = textwrap.dedent('''
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from pqcrypto.sign import ml_dsa_65
    {imp}

    class Signer:
        def __init__(self):
            self._sk = Ed25519PrivateKey.generate()
            self._pk = self._sk.public_key()
            self._ml_pk, self._ml_sk = ml_dsa_65.generate_keypair()

        def sign(self, payload):
            return {r}.sign({mode}, payload, self._sk.sign, lambda p: ml_dsa_65.sign(self._ml_sk, p))

        def _ed_verify(self, payload, sig):
            try:
                self._pk.verify(sig, payload)
                return True
            except Exception:
                return False

        def _ml_verify(self, payload, sig):
            return ml_dsa_65.verify(self._ml_pk, payload, sig)

        def verify(self, payload, sig):
            return {r}.verify({r}.mode(), payload, sig, self._ed_verify, verify_pqc=self._ml_verify)
''')
MIGRATED = {"pkg/signer.py": {"Signer.sign", "Signer.verify"}}


def _trees(tmp_path, patched_src, extra=None, helper=True):
    pre, tree = tmp_path / "pre", tmp_path / "tree"
    (pre / "pkg").mkdir(parents=True)
    (pre / "pkg" / "__init__.py").write_text("")
    (pre / "pkg" / "signer.py").write_text(PRISTINE)
    shutil.copytree(pre, tree)
    (tree / "pkg" / "signer.py").write_text(patched_src)
    for rel, src in (extra or {}).items():
        (tree / rel).parent.mkdir(parents=True, exist_ok=True)
        (tree / rel).write_text(textwrap.dedent(src))
    rel = rollout_helper.install(str(tree), "pkg") if helper else "pkg/" + rollout_helper.FILENAME
    return str(pre), str(tree), rel


def _staged(imp="from . import aegis_pqc_rollout as rollout", r="rollout", mode=None):
    return STAGED.format(imp=imp, r=r, mode=mode or f"{r}.mode()")


def _check(tmp_path, src, migrated=MIGRATED, **kw):
    pre, tree, rel = _trees(tmp_path, src, **kw)
    return rs.check(pre, tree, rel, migrated)


@pytest.mark.parametrize("imp,r", [
    ("from . import aegis_pqc_rollout as rollout", "rollout"),
    ("from . import aegis_pqc_rollout as r", "r"),
    ("from . import aegis_pqc_rollout as pqc", "pqc"),          # an alias that itself matches PQC_NAME
    ("import aegis_pqc_rollout", "aegis_pqc_rollout"),
    ("import pkg.aegis_pqc_rollout", "pkg.aegis_pqc_rollout"),
])
def test_staged_shape_passes(tmp_path, imp, r):
    assert _check(tmp_path, _staged(imp, r)) == []


def test_staged_shape_passes_with_function_imports(tmp_path):
    src = (_staged().replace("from . import aegis_pqc_rollout as rollout",
                             "from .aegis_pqc_rollout import sign as hsign, verify, mode")
           .replace("rollout.sign(", "hsign(").replace("rollout.verify(", "verify(").replace("rollout.mode()", "mode()"))
    assert "rollout." not in src
    assert _check(tmp_path, src) == []


def test_mode_from_local_assigned_by_helper_passes(tmp_path):
    src = _staged().replace("        return rollout.sign(rollout.mode(),",
                            "        m = rollout.mode()\n        return rollout.sign(m,")
    assert _check(tmp_path, src) == []


def test_missing_helper_call_flagged(tmp_path):
    src = _staged().replace("return rollout.verify(rollout.mode(), payload, sig, self._ed_verify, verify_pqc=self._ml_verify)",
                            "return self._ed_verify(payload, sig)").replace(
        "return ml_dsa_65.verify(self._ml_pk, payload, sig)", "return False")
    (p,) = _check(tmp_path, src)
    assert (p.file, p.function, p.reason) == ("pkg/signer.py", "Signer.verify", "missing helper verify call")
    assert rs.hold_reason([p]).startswith("rollout shape: missing helper verify call")


def test_unmigrated_function_needs_no_helper_call(tmp_path):
    src = _staged().replace("return rollout.verify(rollout.mode(), payload, sig, self._ed_verify, verify_pqc=self._ml_verify)",
                            "return self._ed_verify(payload, sig)").replace(
        "return ml_dsa_65.verify(self._ml_pk, payload, sig)", "return False")
    assert _check(tmp_path, src, migrated={"pkg/signer.py": {"Signer.sign"}}) == []


@pytest.mark.parametrize("old,new", [
    # direct PQC call in the function body: bypasses the mode
    ("return rollout.sign(rollout.mode(), payload, self._sk.sign, lambda p: ml_dsa_65.sign(self._ml_sk, p))",
     "ml = ml_dsa_65.sign(self._ml_sk, payload)\n"
     "        return rollout.sign(rollout.mode(), payload, self._sk.sign, lambda p: ml)"),
    # the PQC callable passed in the classical slot
    ("self._sk.sign, lambda p: ml_dsa_65.sign(self._ml_sk, p))",
     "lambda p: ml_dsa_65.sign(self._ml_sk, p), self._sk.sign)"),
])
def test_pqc_call_outside_helper_flagged(tmp_path, old, new):
    src = _staged().replace(old, new)
    assert src != _staged()
    problems = _check(tmp_path, src)
    assert [(p.function, p.reason) for p in problems] == [("Signer.sign", "PQC call outside a helper callable")]


def test_pqc_call_in_unpassed_method_flagged(tmp_path):
    src = _staged().replace("verify_pqc=self._ml_verify", "verify_pqc=None")
    problems = _check(tmp_path, src)
    assert [(p.function, p.reason) for p in problems] == [("Signer._ml_verify", "PQC call outside a helper callable")]


def test_nested_def_passed_as_pqc_callable_passes(tmp_path):
    src = _staged().replace(
        "        return rollout.sign(rollout.mode(), payload, self._sk.sign, lambda p: ml_dsa_65.sign(self._ml_sk, p))",
        "        def _ml(p):\n            return ml_dsa_65.sign(self._ml_sk, p)\n"
        "        return rollout.sign(rollout.mode(), payload, self._sk.sign, sign_pqc=_ml)")
    assert _check(tmp_path, src) == []


@pytest.mark.parametrize("mode", ['"hybrid-only"', "MODE", "self._mode", "os.environ['AEGIS_PQC_SIGNATURE_MODE']"])
def test_hardcoded_mode_flagged(tmp_path, mode):
    problems = _check(tmp_path, _staged(mode=mode))
    assert [(p.function, p.reason) for p in problems] == [("Signer.sign", "mode is not a helper mode() call")]


def test_hardcoded_mode_flagged_literal_example(tmp_path):
    (p,) = _check(tmp_path, _staged(mode='"hybrid-only"'))
    assert rs.hold_reason([p]).startswith("rollout shape: mode is not a helper mode() call at pkg/signer.py:")


def test_modified_helper_flagged(tmp_path):
    pre, tree, rel = _trees(tmp_path, _staged())
    with open(os.path.join(tree, rel), "a") as f:
        f.write("\n# edited\n")
    problems = rs.check(pre, tree, rel, MIGRATED)
    assert [(p.file, p.reason) for p in problems] == [(rel, "helper missing or modified")]
    os.remove(os.path.join(tree, rel))
    assert [p.reason for p in rs.check(pre, tree, rel, MIGRATED)] == ["helper missing or modified"]


def test_unparsable_patched_file_is_unchecked(tmp_path):
    assert _check(tmp_path, "def broken(:\n") == []


@pytest.mark.parametrize("rel,src", [
    ("pkg/__init__.py", "aegis_pqc_rollout = object()\n"),
    ("pkg/__init__.py", "import json as aegis_pqc_rollout\n"),
    ("pkg/__init__.py", "from .fake import thing as aegis_pqc_rollout\n"),
    ("pkg/__init__.py", "def aegis_pqc_rollout():\n    pass\n"),
    ("pkg/boot.py", "import sys\nsys.modules['pkg.aegis_pqc_rollout'] = object()\n"),
    ("pkg/boot.py", "import sys\nsys.modules.setdefault('aegis_pqc_rollout', object())\n"),
    ("pkg/boot.py", "import pkg\nsetattr(pkg, 'aegis_pqc_rollout', object())\n"),
    ("pkg/boot.py", "import pkg\npkg.aegis_pqc_rollout = object()\n"),
])
def test_helper_shadowed_flagged(tmp_path, rel, src):
    problems = _check(tmp_path, _staged(), extra={rel: src})
    assert [(p.file, p.reason) for p in problems] == [(rel, "helper shadowed")]


_W = "AEGIS_PQC_SIGNATURE_MODE"


@pytest.mark.parametrize("src", [
    f"import os\nos.environ['{_W}'] = 'accept-both'\n",
    f"import os\nos.environ.setdefault('{_W}', 'sign-hybrid')\n",
    f"import os\nos.environ.update({{'{_W}': 'classical'}})\n",
    f"import os\nos.environ.update({_W}='classical')\n",
    f"import os\nos.environ.pop('{_W}', None)\n",
    f"import os\nos.environ.__setitem__('{_W}', 'classical')\n",
    f"import os\nos.environ.__delitem__('{_W}')\n",
    f"import os\ndel os.environ['{_W}']\n",
    f"import os\nos.environ['{_W}'] += ''\n",
    f"import os\nos.environ |= {{'{_W}': 'classical'}}\n",
    f"import os\nos.environ['X'], os.environ['{_W}'] = 'a', 'b'\n",
    f"import os\nos.putenv('{_W}', 'classical')\n",
    f"import os\nos.unsetenv('{_W}')\n",
    "import os\nos.environ['AEGIS_PQC_PEER_KEYS'] = '{}'\n",
    "import os\nM = 'MODE'\nos.environ[f'AEGIS_PQC_SIGNATURE_{M}'] = 'classical'\n",
    f"from os import environ\nenviron['{_W}'] = 'classical'\n",
    f"from os import environ as E\nE.setdefault('{_W}', 'classical')\n",
    f"from os import putenv as P\nP('{_W}', 'classical')\n",
    "import os\nfrom . import aegis_pqc_rollout as rollout\nos.environ[rollout.SETTING] = 'classical'\n",
    "import os\nfrom .aegis_pqc_rollout import PEER_KEYS_SETTING as K\nos.environ.setdefault(K, '{}')\n",
    f"import os\ndef boot():\n    os.environ['{_W}'] = 'classical'\n",
])
def test_rollout_setting_written_flagged(tmp_path, src):
    problems = _check(tmp_path, _staged(), extra={"pkg/boot.py": src})
    assert [(p.file, p.reason) for p in problems] == [("pkg/boot.py", "rollout setting written")], problems


@pytest.mark.parametrize("rel,src", [
    ("pkg/boot.py", f"import os\nm = os.environ.get('{_W}', 'accept-both')\nn = os.environ['{_W}']\n"),
    ("pkg/boot.py", f"import os\nok = '{_W}' in os.environ\nos.getenv('{_W}')\n"),
    ("pkg/boot.py", "import os\nos.environ['OTHER_SETTING'] = '1'\nos.environ.setdefault('X', 'AEGIS')\n"),
    ("tests/test_boot.py", f"import os\nos.environ['{_W}'] = 'hybrid-only'\n"),   # test files may set it
])
def test_rollout_setting_reads_and_test_files_not_flagged(tmp_path, rel, src):
    assert _check(tmp_path, _staged(), extra={rel: src}) == []


def test_legitimate_helper_import_is_not_shadowing(tmp_path):
    extra = {"pkg/__init__.py": "from . import aegis_pqc_rollout\n", "pkg/flat.py": "import aegis_pqc_rollout\n"}
    assert _check(tmp_path, _staged(), extra=extra) == []


def test_preexisting_shadow_like_code_in_unchanged_file_ignored(tmp_path):
    pre, tree, rel = _trees(tmp_path, _staged())
    for root in (pre, tree):
        with open(os.path.join(root, "pkg", "legacy.py"), "w") as f:
            f.write("aegis_pqc_rollout = None\n")
    assert rs.check(pre, tree, rel, MIGRATED) == []


def test_helper_aliases_resolves_import_forms():
    refs = rs.helper_aliases(ast.parse(textwrap.dedent('''
        import aegis_pqc_rollout
        import pkg.aegis_pqc_rollout as a
        from . import aegis_pqc_rollout as b
        from pkg import aegis_pqc_rollout
        from .aegis_pqc_rollout import sign as s, verify, mode
        import json as aegis_pqc_rollout_not
        from .other import sign as t
    ''')))
    assert refs.modules == frozenset({"aegis_pqc_rollout", "a", "b"})
    assert refs.functions == {"s": "sign", "verify": "verify", "mode": "mode"}


def test_functions_at_maps_lines_to_collected_functions():
    src = textwrap.dedent('''
        X = 1
        class C:
            def m(self):
                def inner():
                    return 2
                return inner()
        def f():
            return 3
    ''')
    assert rs.functions_at(src, {2, 6, 9}) == {"C.m", "f"}


def test_orchestrator_holds_on_rollout_shape(tmp_path, monkeypatch):
    """End to end: a staged patch that hard-codes the mode HOLDs right after the wire-contract check."""
    o = Orchestrator(_Capture(), SandboxRunner(backend="none"), Budgets(patch_attempts=1), allow_unsandboxed=True,
                     scope=scopes.load(scopes.QUALIFICATION_SCOPE), rollout="staged")
    patched = textwrap.dedent('''
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
        import aegis_pqc_rollout as rollout
        class TokenService:
            def __init__(self, private_key=None):
                self._sk = private_key or Ed25519PrivateKey.generate()
                self._pk = self._sk.public_key()
            def public_key_bytes(self): return self._pk.public_bytes_raw()
            def _ml_dsa_sign(self, p): return b""
            def _ml_dsa_verify(self, p, s): return False
            def _ed_verify(self, payload, signature):
                try: self._pk.verify(signature, payload); return True
                except Exception: return False
            def sign(self, payload: bytes) -> bytes:
                return rollout.sign("hybrid-only", payload, self._sk.sign, self._ml_dsa_sign)
            def verify(self, payload: bytes, signature: bytes) -> bool:
                return rollout.verify(rollout.mode(), payload, signature, self._ed_verify, self._ml_dsa_verify)
    ''')

    def patch_phase(self, tree, w, it, cmd, guard=None):
        with open(os.path.join(tree, "token_service.py"), "w") as f:
            f.write(patched)
        return "diff"
    monkeypatch.setattr(Orchestrator, "_patch_phase", patch_phase)
    monkeypatch.setattr("aegis.remediate.orchestrator.rescan.uncovered", lambda *a, **k: [])
    rec = o.run(os.path.join(FIX, "token", "before"), str(tmp_path / "out"))
    (it,) = rec["items"]
    assert it["verdict"].startswith("HOLD - rollout shape: mode is not a helper mode() call at token_service.py:")
    assert it["rollout_shape"]["checked"] is True
    assert [p["reason"] for p in it["rollout_shape"]["problems"]] == ["mode is not a helper mode() call"]
    assert it["wire_contract"]["checked"] is True


_HEAD = '''
from pqcrypto.sign import ml_dsa_65
from . import aegis_pqc_rollout as rollout
'''


@pytest.mark.parametrize("body,expected", [
    # (a) a slot-passed method called directly elsewhere bypasses the mode
    ('''
class S:
    def _second(self, p):
        return ml_dsa_65.sign(self._ml_sk, p)
    def sign(self, p):
        return rollout.sign(rollout.mode(), p, self._sk.sign, self._second)
    def sign_hybrid(self, p):
        return self._sk.sign(p) + self._second(p)
''', [("S.sign_hybrid", 8)]),
    # (b) same-named method in another class is not vouched for by A passing its own _x
    ('''
class A:
    def _x(self, p):
        return ml_dsa_65.sign(self._ml_sk, p)
    def sign(self, p):
        return rollout.sign(rollout.mode(), p, self._sk.sign, self._x)
class B:
    def _x(self, p):
        return ml_dsa_65.sign(self._ml_sk, p)
    def sign(self, p):
        return self._x(p)
''', [("B._x", 9)]),
    # (c) nested defs with the same name in different functions: only the passed one is allowed
    ('''
def f(p):
    def _x(q):
        return ml_dsa_65.sign(SK, q)
    return rollout.sign(rollout.mode(), p, ED.sign, sign_pqc=_x)
def g(p):
    def _x(q):
        return ml_dsa_65.sign(SK, q)
    return _x(p)
''', [("g", 8)]),
    # (d) a function passing itself in the PQC slot does not exempt its own body
    ('''
class Signer:
    def sign(self, payload):
        if FLAG:
            return rollout.sign(rollout.mode(), payload, self._sk.sign, self.sign)
        return self._sk.sign(payload) + ml_dsa_65.sign(self._ml_sk, payload)
''', [("Signer.sign", 6)]),
])
def test_slot_passed_defs_resolve_lexically(tmp_path, body, expected):
    problems = _check(tmp_path, _HEAD + body, migrated={})
    assert [(p.function, p.line - 3, p.reason) for p in problems] == [(f, ln, "PQC call outside a helper callable")
                                                                     for f, ln in expected]


def test_base_class_slot_method_and_lambda_calling_it_pass(tmp_path):
    src = _HEAD + '''
class Base:
    def _ml(self, p):
        return ml_dsa_65.sign(self._ml_sk, p)
class S(Base):
    def sign(self, p):
        return rollout.sign(rollout.mode(), p, self._sk.sign, self._ml)
    def sign2(self, p):
        return rollout.sign(rollout.mode(), p, self._sk.sign, lambda q: self._ml(q))
'''
    assert _check(tmp_path, src, migrated={}) == []


def _ifexp(tmp_path, branch):
    src = _staged().replace("verify_pqc=self._ml_verify", f"verify_pqc={branch}")
    return _check(tmp_path, src)


@pytest.mark.parametrize("branch", ["self._ml_verify if payload else None",
                                    "None if not payload else (self._ml_verify if sig else None)"])
def test_conditional_pqc_slot_with_callable_or_none_passes(tmp_path, branch):
    assert _ifexp(tmp_path, branch) == []


def test_conditional_pqc_slot_with_raw_pqc_reference_flagged(tmp_path):
    problems = _ifexp(tmp_path, "self._ml_verify if payload else ml_dsa_65.verify")
    assert [(p.function, p.reason) for p in problems] == [("Signer.verify", "PQC call outside a helper callable")]


def test_conditional_pqc_slot_with_unresolvable_branch_stays_unchecked(tmp_path):
    # an unresolvable name is unchecked, as a bare one in the slot is today; it vouches for nothing
    problems = _ifexp(tmp_path, "mystery if payload else None")
    assert [(p.function, p.reason) for p in problems] == [("Signer._ml_verify", "PQC call outside a helper callable")]


@pytest.mark.parametrize("imp,call", [("import functools", "functools.partial"), ("from functools import partial", "partial")])
def test_partial_of_raw_pqc_function_in_slots_passes(tmp_path, imp, call):
    src = _staged().replace("from pqcrypto.sign import ml_dsa_65", "from pqcrypto.sign import ml_dsa_65\n" + imp).replace(
        "lambda p: ml_dsa_65.sign(self._ml_sk, p)", f"{call}(ml_dsa_65.sign, self._ml_sk)").replace(
        "verify_pqc=self._ml_verify", f"verify_pqc={call}(ml_dsa_65.verify, self._ml_pk)").replace(
        "return ml_dsa_65.verify(self._ml_pk, payload, sig)", "return False")  # the old method is now unused
    assert "ml_dsa_65.sign, self._ml_sk" in src and "ml_dsa_65.verify, self._ml_pk" in src
    assert _check(tmp_path, src) == []


def test_bare_raw_pqc_reference_in_sign_slot_still_flagged(tmp_path):
    src = _staged().replace("lambda p: ml_dsa_65.sign(self._ml_sk, p)", "ml_dsa_65.sign")
    problems = _check(tmp_path, src)
    assert [(p.function, p.reason) for p in problems] == [("Signer.sign", "PQC call outside a helper callable")]


def _via_local(tmp_path, *assigns, arg="v"):
    # the PQC slot gets a local name; `assigns` are the lines that bind it inside Signer.verify
    body = "".join(f"        {a}\n" for a in assigns)
    src = _staged().replace("        return rollout.verify(rollout.mode(), payload, sig, self._ed_verify, verify_pqc=self._ml_verify)",
                            body + f"        return rollout.verify(rollout.mode(), payload, sig, self._ed_verify, verify_pqc={arg})")
    assert body in src
    return [(p.function, p.reason) for p in _check(tmp_path, src)]


@pytest.mark.parametrize("assigns", [
    ("v = self._ml_verify if self._ml_pk is not None else None",),          # the shape the prompt invites
    ("v = None", "if self._ml_pk is not None:", "    v = self._ml_verify"),  # every binding is a callable or None
    ("v = self._ml_verify",),
    ("v: object = self._ml_verify if payload else None",),
])
def test_local_name_in_pqc_slot_bound_to_callable_or_none_passes(tmp_path, assigns):
    assert _via_local(tmp_path, *assigns) == []


OUTSIDE_ML = [("Signer._ml_verify", "PQC call outside a helper callable")]


@pytest.mark.parametrize("assigns", [
    ("v = self._ml_verify", "for v in (None,): pass"),     # a binding that is not a plain assignment: unresolved
    ("v = self._ml_verify", "v += 0"),
    ("global v", "v = self._ml_verify"),
    ("(v := self._ml_verify)",),
])
def test_local_name_with_unresolvable_binding_stays_unchecked(tmp_path, assigns):
    assert _via_local(tmp_path, *assigns) == OUTSIDE_ML


def test_local_name_bound_to_raw_pqc_reference_flagged(tmp_path):
    problems = _via_local(tmp_path, "v = self._ml_verify", "if payload:", "    v = ml_dsa_65.verify")
    assert ("Signer.verify", "PQC call outside a helper callable") in problems


def test_parameter_name_in_pqc_slot_stays_unchecked(tmp_path):
    src = _staged().replace("def verify(self, payload, sig):", "def verify(self, payload, sig, v=None):").replace(
        "verify_pqc=self._ml_verify", "verify_pqc=v")
    assert [(p.function, p.reason) for p in _check(tmp_path, src)] == OUTSIDE_ML


def test_local_name_vouched_def_called_directly_elsewhere_flagged(tmp_path):
    src = _staged().replace("verify_pqc=self._ml_verify)", "verify_pqc=v)").replace(
        "    def verify(self, payload, sig):\n",
        "    def verify(self, payload, sig):\n        v = self._ml_verify if payload else None\n"
        "        self._ml_verify(payload, sig)\n")
    assert "        self._ml_verify(payload, sig)\n" in src
    assert ("Signer.verify", "PQC call outside a helper callable") in [(p.function, p.reason) for p in _check(tmp_path, src)]


@pytest.mark.parametrize("extra", [
    ("v and v(payload, sig)",),               # a direct call through the resolved name bypasses the mode
    ("w = v", "w(payload, sig)"),             # ... also through a chained local name
])
def test_direct_call_through_resolved_local_name_flagged(tmp_path, extra):
    problems = _via_local(tmp_path, "v = self._ml_verify if self._ml_pk is not None else None", *extra)
    assert ("Signer.verify", "PQC call outside a helper callable") in problems
