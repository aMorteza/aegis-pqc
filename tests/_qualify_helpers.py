"""Shared test helpers: the reference model's recorded answers for the remediation fixtures.

Used by test_qualify (qualification replay), test_finding_scope (staged SHIP bundle) and tools/measure.py."""
import os
import re
import shutil
import tempfile

import test_remediate as tr

from aegis import rollout_helper
from aegis import scope as scopes
from aegis.qualify import DEFAULT_FIXTURES, load_expectation

ECOSYSTEM = {"Python": "pypi", "Go": "go", "Rust": "crates"}
REF_TEST_FILE = {"Python": "reference_tests.py", "Go": "reference_tests.go", "Rust": "reference_tests.rs"}
REF_TEST_PATH = {"Python": "tests/test_pqc_reference.py"}


def _root(name):
    return os.path.join(DEFAULT_FIXTURES, name)


def _exp(name):
    return load_expectation(os.path.join(_root(name), "before"))


def _lang(name):
    return _exp(name).get("language", "Python")


def _ref_test_path(name):
    return _exp(name).get("reference_tests_path") or REF_TEST_PATH[_lang(name)]


def reference_tests(name):
    """[(work item, reference test source file, tree path)] in plan order. One item by default; a multi-item fixture
    maps each item's directory to its own pair in expected.json "reference_tests"."""
    items = tr.items_for(name)
    per_item = _exp(name).get("reference_tests")
    if per_item is None:
        (w,) = items
        return [(w, REF_TEST_FILE[_lang(name)], _ref_test_path(name))]
    assert sorted(per_item) == sorted(w.directory for w in items), name
    return [(w, *per_item[w.directory]) for w in items]


def _reference_tree(name):
    return os.path.join(_root(name), _exp(name).get("reference", "after"))


def reference_diff(name):
    """before -> reference diff without the rollout helper: Aegis installs it for staged items, and a patch may not
    touch it. Cutover reference trees have no helper, so their diff is unchanged."""
    with tempfile.TemporaryDirectory() as td:
        ref = os.path.join(td, "ref")
        shutil.copytree(_reference_tree(name), ref, ignore=shutil.ignore_patterns(rollout_helper.FILENAME, "__pycache__"))
        diff, touches = tr.make_diff(os.path.join(_root(name), "before"), ref)
    return diff, touches


def _staged(name):
    """Does the qualification scope stage this fixture's items (Python Ed25519)?"""
    w = tr.items_for(name)[0]
    return scopes.load(scopes.QUALIFICATION_SCOPE).strategy(w.policy.id, w.language) == "staged"


_HUNK = re.compile(r"^@@ -\d+(?:,(\d+))? \+\d+(?:,(\d+))? @@")


def split_diff(diff: str) -> list[tuple[str, str]]:
    """[(new path, file section)] of a unified diff. A section starts at `diff --git` or at a `--- `/`+++ ` header
    pair outside a hunk (hunk bodies are skipped by their line counts, so a removed line that starts with "-- " is
    never a header); lines before the first header are a preamble and are ignored. A deletion (`+++ /dev/null`)
    raises: a reference patch never deletes files."""
    lines = diff.splitlines(True)
    out, cur, i = [], None, 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("diff --git "):
            cur = [line]
            out.append([None, cur]); i += 1
            continue
        if line.startswith("--- ") and i + 1 < len(lines) and lines[i + 1].startswith("+++ "):
            new = lines[i + 1][4:].rstrip("\n").split("\t")[0]
            if new == "/dev/null":
                raise ValueError(f"deletion in reference diff: {line[4:].strip()}")
            path = new[2:] if new.startswith("b/") else new
            if not (out and out[-1][0] is None):  # no `diff --git` section waiting for its header: start one
                cur = []
                out.append([None, cur])
            out[-1][0] = path
            cur += [line, lines[i + 1]]
            i += 2
            continue
        m = _HUNK.match(line)
        if m and cur is not None:
            old_n, new_n = int(m.group(1) or 1), int(m.group(2) or 1)
            cur.append(line); i += 1
            while (old_n > 0 or new_n > 0) and i < len(lines):
                body = lines[i]
                if body.startswith("\\"):
                    pass  # "\ No newline at end of file"
                elif body.startswith("-"):
                    old_n -= 1
                elif body.startswith("+"):
                    new_n -= 1
                else:
                    old_n -= 1; new_n -= 1
                cur.append(body); i += 1
            while i < len(lines) and lines[i].startswith("\\"):
                cur.append(lines[i]); i += 1
            continue
        if cur is not None:
            cur.append(line)
        i += 1
    for p, _ in out:
        if p is None:
            raise ValueError("diff section without a +++ header")
    return [(p, "".join(c)) for p, c in out]


def _item_diff(diff, touches, w):
    """The part of a whole-fixture diff inside one work item's allowed paths."""
    keep = [t for t in touches if any(t.startswith(a) for a in w.allowed_paths)]
    sections = split_diff(diff)
    assert {p for p, _ in sections} == set(touches), "diff sections and touched paths disagree"
    return "".join(text for p, text in sections if p in keep), keep


def reference_script(name, refuse=False):
    """What the reference model answers on each fixture, recorded: patch (before -> reference tree), tests, PR text,
    once per work item."""
    exp = _exp(name)
    if refuse or exp.get("reference") == "refuse":
        return [{"__stop__": "refusal", "detail": "cannot migrate without breaking deployed verifiers"}]
    lang = _lang(name)
    diff, touches = reference_diff(name)
    plan = reference_tests(name)
    script = []
    for w, src, path in plan:
        d, t = _item_diff(diff, touches, w) if len(plan) > 1 else (diff, touches)
        p = tr.proposal(w.id, d, t, exp.get("dependencies", ["pqcrypto"]))
        for dep in p["new_dependencies"]:
            dep["ecosystem"] = ECOSYSTEM[lang]
        if w.policy.rule == "ECDH_X25519":
            p["key_material_changes"] = [{"kind": "new-keypair", "algorithm": "ML-KEM-768", "persisted_via": "in-memory"}]
        with open(os.path.join(_root(name), src), encoding="utf-8") as f:
            tests = f.read()
        script += [p, tr.make_test_proposal(w.id, tests, path=path), tr.PR_DESC]
    return script
