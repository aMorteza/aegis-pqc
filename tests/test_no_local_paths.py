"""Signed evidence never records the local directory a scan ran in (usernames, internal folder names).

`inventory.root` feeds `inventory_hash`, which the bundle signs, so a leaked path cannot be redacted after signing.
"""
import base64
import binascii
import json
import os
import re
import shutil

import pytest

from aegis import scope as scopes
from aegis.inference.adapters import RecordedPort
from aegis.qualify import DEFAULT_FIXTURES
from aegis.remediate.orchestrator import Budgets, Orchestrator
from aegis.sandbox import SandboxRunner
from aegis.scanner import scan_path

from _qualify_helpers import reference_script  # noqa: E402

DRIVE = re.compile(r"^[A-Za-z]:[\\/]")
B64 = re.compile(r"^[A-Za-z0-9+/]{42,}={0,2}$")


def _is_base64_blob(s):
    """Keys and signatures are base64, whose alphabet includes '/', so about 1 in 64 starts with one."""
    if not B64.match(s) or len(s) % 4:
        return False
    try:
        base64.b64decode(s, validate=True)
    except (binascii.Error, ValueError):
        return False
    return True


def _strings(x):
    if isinstance(x, dict):
        for k, v in x.items():
            yield from _strings(k)
            yield from _strings(v)
    elif isinstance(x, list):
        for v in x:
            yield from _strings(v)
    elif isinstance(x, str):
        yield x


def _local_markers(*dirs):
    out = {os.path.expanduser("~")}
    for d in dirs:
        out |= {str(d), os.path.realpath(d)}
    return {m for m in out if m and m not in ("/", ".")}


def assert_no_local_path(doc, *dirs):
    text = json.dumps(doc, ensure_ascii=False)
    for m in _local_markers(*dirs):
        assert m not in text, f"local path {m!r} recorded"
    for s in _strings(doc):
        if _is_base64_blob(s):
            continue
        # A leading backslash alone is a regex escape (policy patterns), so only UNC paths count.
        assert not s.startswith(("/", "\\\\", "~/")), f"absolute path recorded: {s[:120]!r}"
        assert not DRIVE.match(s), f"drive-letter path recorded: {s[:120]!r}"


def test_base64_blobs_starting_with_a_slash_are_not_paths():
    blob = base64.b64encode(b"\xfc" + bytes(range(64))).decode()
    assert blob.startswith("/")
    assert_no_local_path({"signature": blob})
    for path in ("/home/alice/repo", "/tmp/build/out", "/Users/someone/Developer/aegis-pqc/evidence/run/home"):
        with pytest.raises(AssertionError):
            assert_no_local_path({"root": path})


def test_inventory_root_is_not_a_local_path(tmp_path):
    src = tmp_path / "secret-team" / "webhook"
    shutil.copytree(os.path.join(DEFAULT_FIXTURES, "webhook", "before"), src)
    inv = scan_path(str(src))
    assert inv["root"] == "."
    assert_no_local_path(inv, tmp_path)


def test_inventory_hash_does_not_depend_on_where_the_tree_lives(tmp_path):
    a, b = tmp_path / "a" / "repo", tmp_path / "elsewhere" / "repo"
    for d in (a, b):
        shutil.copytree(os.path.join(DEFAULT_FIXTURES, "webhook", "before"), d)
    assert scan_path(str(a)) == scan_path(str(b))


def test_shipped_run_record_contains_no_absolute_path(tmp_path):
    pytest.importorskip("jsonschema")
    src = tmp_path / "secret-team" / "webhook"
    shutil.copytree(os.path.join(DEFAULT_FIXTURES, "webhook", "before"), src)
    out = tmp_path / "out"
    run = Orchestrator(RecordedPort(reference_script("webhook"), model="reference"), SandboxRunner(backend="none"),
                       Budgets(patch_attempts=2, test_attempts=1), allow_unsandboxed=True,
                       scope=scopes.load(scopes.QUALIFICATION_SCOPE)).run(str(src), str(out))
    assert run["items"][0]["verdict"] == "SHIP", run["items"][0]["verdict"]
    att = out / "tree" / ".aegis" / "attestations"
    (name,) = os.listdir(att)
    with open(att / name, encoding="utf-8") as f:
        rec = json.load(f)
    assert rec["inventory"]["root"] == "."
    assert_no_local_path(rec, tmp_path)


def test_cli_scan_names_suppression_and_baseline_files_without_local_paths(tmp_path):
    from aegis.cli import main
    src = tmp_path / "secret-team" / "webhook"
    shutil.copytree(os.path.join(DEFAULT_FIXTURES, "webhook", "before"), src)
    (src / ".aegis").mkdir()
    inside = src / ".aegis" / "custom-suppressions.json"
    outside = tmp_path / "private" / "base.json"
    outside.parent.mkdir()
    inside.write_text(json.dumps({"version": 1, "suppressions": []}))
    outside.write_text(json.dumps({"version": 1, "ids": []}))
    out = tmp_path / "out"
    main(["scan", str(src), "--out", str(out), "--suppressions", str(inside), "--baseline", str(outside)])
    with open(out / "inventory.json", encoding="utf-8") as f:
        inv = json.load(f)
    assert inv["suppressions"]["file"] == ".aegis/custom-suppressions.json"
    assert inv["baseline"]["file"] == "base.json"
    assert_no_local_path(inv, tmp_path)
    with open(out / "attestation-bundle.json", encoding="utf-8") as f:
        assert_no_local_path(json.load(f), tmp_path)
