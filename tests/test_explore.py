import os

import pytest

from aegis.remediate.explore import TOOLS, Explorer


@pytest.fixture
def tree(tmp_path):
    (tmp_path / "a").mkdir()
    (tmp_path / "a/x.py").write_text("def sign():\n    return 1\n\nX = 2\n")
    (tmp_path / "b").mkdir()
    (tmp_path / "b/y.py").write_text("from a.x import sign\nsign()\n" + "x = 1\n" * 100)
    os.symlink("/etc", tmp_path / "link")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git/config").write_text("[core]\n")
    (tmp_path / ".aegis").mkdir()
    (tmp_path / ".aegis/k").write_text("k")
    (tmp_path / "secret.txt").write_text("key=AKIA" + "ABCDEFGHIJKLMNOP" + "\n")
    (tmp_path / "bin.dat").write_bytes(b"ab\x00cd")
    (tmp_path / "pyproject.toml").write_text('[project]\ndependencies = [\n  "jsonschema>=4",\n]\n')
    return tmp_path


def test_tool_specs():
    assert [t.name for t in TOOLS] == [
        "list_files", "read_file_range", "search_symbol", "find_references", "inspect_manifest"]


def test_read_refuses_escapes(tree):
    ex = Explorer(str(tree))
    for p in ("../x", "/etc/passwd", "link/hosts", ".git/config", ".aegis/k"):
        assert ex.run("read_file_range", {"path": p}).error, p


def test_read_range_and_binary(tree):
    ex = Explorer(str(tree))
    r = ex.run("read_file_range", {"path": "a/x.py", "start": 2, "end": 2})
    assert r.content == "2:     return 1" and not r.error
    assert ex.run("read_file_range", {"path": "bin.dat"}).error
    assert ex.run("read_file_range", {"path": "nope.py"}).error


def test_read_default_cap_400_lines(tree):
    (tree / "long.txt").write_text("".join(f"l{i}\n" for i in range(1000)))
    out = Explorer(str(tree)).run("read_file_range", {"path": "long.txt"}).content
    assert out.splitlines()[-1].startswith("400: ")


def test_list_files_hides_and_skips_symlinks(tree):
    out = Explorer(str(tree)).run("list_files", {}).content.splitlines()
    assert "a/x.py" in out
    assert not any(p.startswith((".git", ".aegis", "link")) for p in out)
    assert Explorer(str(tree)).run("list_files", {"glob": "a/*.py"}).content == "a/x.py"


def test_symbols_and_references(tree):
    ex = Explorer(str(tree))
    assert "a/x.py:1: function sign" in ex.run("search_symbol", {"name": "sign"}).content
    assert "a/x.py:4: variable X" in ex.run("search_symbol", {"name": "X"}).content
    assert "b/y.py:" in ex.run("find_references", {"name": "sign"}).content
    only = ex.run("find_references", {"name": "sign", "path": "a/x.py"}).content
    assert "b/y.py" not in only


def test_symbol_regex_non_python(tree):
    (tree / "m.go").write_text("package m\nfunc Sign() {}\n")
    assert "m.go:2: func Sign" in Explorer(str(tree)).run("search_symbol", {"name": "Sign"}).content


def test_secrets_scrubbed_and_truncation(tree):
    ex = Explorer(str(tree), max_bytes=200)
    r = ex.run("read_file_range", {"path": "secret.txt"})
    assert "AKIA" not in r.content and r.redactions >= 1
    big = ex.run("find_references", {"name": "x"})
    assert big.truncated and "[truncated:" in big.content


def test_truncation_utf8_boundary(tree):
    (tree / "u.txt").write_text("é" * 100)
    r = Explorer(str(tree), max_bytes=51).run("read_file_range", {"path": "u.txt"})
    assert r.truncated and "�" not in r.content


def test_inspect_manifest(tree):
    out = Explorer(str(tree), allowed_dependencies=("foo",)).run("inspect_manifest", {}).content
    assert "pyproject.toml" in out and "jsonschema>=4" in out and "foo" in out


def test_unknown_tool_and_bad_args(tree):
    ex = Explorer(str(tree))
    assert ex.run("write_file", {}).error
    assert ex.run("read_file_range", {"path": 3}).error
    assert ex.run("list_files", {"limit": 501}).error


def test_protected_dirs_not_bypassed(tree):
    os.symlink(".git", tree / "g")
    os.symlink(".git/config", tree / "gf")
    ex = Explorer(str(tree))
    for p in ("./.git/config", "./.aegis/k", "g/config", "gf", "a/../.git/config"):
        assert ex.run("read_file_range", {"path": p}).error, p
    for p in (".git", "./.git", "g", ".aegis"):
        r = ex.run("find_references", {"name": "core", "path": p})
        assert r.error or ".git" not in r.content, p
    assert "[core]" not in ex.run("find_references", {"name": "core"}).content
    assert "gf" not in ex.run("list_files", {}).content.splitlines()
