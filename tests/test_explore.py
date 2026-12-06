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


# ------------------------------------------------------------ final-review fixes

KEY_BODY = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7"


def _key_file(tree, name="cfg.txt"):
    lines = ["# header", "x = 1", "-----BEGIN PRIVATE KEY-----", KEY_BODY, KEY_BODY + "2",
             "-----END PRIVATE KEY-----", "after_key = 2"]
    (tree / name).write_text("\n".join(lines) + "\n")
    return name


def test_partial_read_of_private_key_block_is_scrubbed(tree):
    """C2: a window that cuts the BEGIN/END pair still never returns the key body; line numbers stay true."""
    name = _key_file(tree)
    ex = Explorer(str(tree))
    for start, end in ((3, 7), (4, 4), (4, 5), (1, 4), (5, 7)):
        r = ex.run("read_file_range", {"path": name, "start": start, "end": end})
        assert KEY_BODY not in r.content and not r.error, (start, end, r.content)
    r = ex.run("read_file_range", {"path": name, "start": 3, "end": 7})
    assert r.redactions == 1 and "7: after_key = 2" in r.content, r.content
    r = ex.run("read_file_range", {"path": name, "start": 4, "end": 7})
    assert "7: after_key = 2" in r.content, r.content
    full = ex.run("read_file_range", {"path": name})
    assert full.redactions == 1 and "7: after_key = 2" in full.content


def test_find_references_and_search_symbol_on_key_body_are_scrubbed(tree):
    name = _key_file(tree)
    ex = Explorer(str(tree))
    r = ex.run("find_references", {"name": KEY_BODY})
    assert KEY_BODY not in r.content
    r = ex.run("find_references", {"name": "after_key", "path": name})
    assert f"{name}:7:" in r.content
    (tree / "k.py").write_text('K = """\n-----BEGIN PRIVATE KEY-----\n' + KEY_BODY +
                               '\n-----END PRIVATE KEY-----\n"""\ndef after():\n    pass\n')
    assert "k.py:6: function after" in ex.run("search_symbol", {"name": "after"}).content


def test_symlink_denied_set_refuses_and_hides(tmp_path):
    """C1: paths the orchestrator found to be symlinks in the repo are refused and hidden even after copytree
    dereferenced them into regular files/dirs."""
    (tmp_path / "link.txt").write_text("outside creds\n")
    (tmp_path / "linkdir").mkdir()
    (tmp_path / "linkdir/inner.txt").write_text("outside dir creds\n")
    (tmp_path / "ok.py").write_text("creds = 1\n")
    ex = Explorer(str(tmp_path), denied=frozenset({"link.txt", "LinkDir"}))
    for p in ("link.txt", "LINK.TXT", "linkdir/inner.txt", "./linkdir/inner.txt"):
        assert ex.run("read_file_range", {"path": p}).error, p
    listing = ex.run("list_files", {}).content.splitlines()
    assert listing == ["ok.py"]
    refs = ex.run("find_references", {"name": "creds"}).content
    assert "outside" not in refs and "ok.py:1:" in refs
    assert ex.run("find_references", {"name": "creds", "path": "linkdir"}).error


def test_denied_manifest_is_not_read(tmp_path):
    (tmp_path / "pyproject.toml").write_text('[project]\ndependencies = [\n  "evil>=1",\n]\n')
    out = Explorer(str(tmp_path), denied=frozenset({"pyproject.toml"})).run("inspect_manifest", {}).content
    assert "evil" not in out


def _mkdir_case(tree, name):
    """Create `name`, or reuse an existing case-variant on a case-insensitive filesystem."""
    try:
        (tree / name).mkdir()
    except FileExistsError:
        pass
    return tree / name


def test_protected_and_hidden_dirs_case_insensitive(tree):
    """I1: `.GIT/config` and `.Aegis/x` are refused whatever the case."""
    ex = Explorer(str(tree))
    _mkdir_case(tree, ".GIT")
    (tree / ".GIT" / "config").write_text("[core]\n")
    _mkdir_case(tree, ".Aegis")
    (tree / ".Aegis" / "x").write_text("attest core\n")
    for p in (".GIT/config", ".Git/config", ".Aegis/x", ".AEGIS/x", "./.aEgIs/x"):
        assert ex.run("read_file_range", {"path": p}).error, p
    for p in (".AEGIS", ".Git"):
        r = ex.run("find_references", {"name": "core", "path": p})
        assert r.error or not r.content, (p, r.content)
    _mkdir_case(tree, "__PYCACHE__")
    (tree / "__PYCACHE__" / "m.pyc.txt").write_text("core\n")
    _mkdir_case(tree, "Node_Modules")
    (tree / "Node_Modules" / "dep.js").write_text("core\n")
    listing = ex.run("list_files", {}).content.splitlines()
    assert not any(p.casefold().startswith((".git", ".aegis", "__pycache__", "node_modules")) for p in listing), listing
    assert "core" not in ex.run("find_references", {"name": "core"}).content


SECRET_FILES = (".env", ".env.local", ".ENV", "server.pem", "tls.KEY", "id_rsa", "id_rsa.pub", "id_ed25519",
                "id_ecdsa", "id_dsa", ".npmrc", ".pypirc", ".netrc", "c.p12", "c.pfx", "k.jks", "a.keystore",
                "credentials", "credentials.json", "sub/.env")


def test_secret_files_refused_and_hidden(tree):
    """I2(a)."""
    (tree / "sub").mkdir()
    for n in SECRET_FILES:
        try:
            (tree / n).write_text("DB_PASSWORD=hunter2hunter2\n")
        except OSError:
            pass
    ex = Explorer(str(tree))
    for n in SECRET_FILES:
        r = ex.run("read_file_range", {"path": n})
        assert r.error and "hunter2" not in r.content, n
        if (tree / n).exists():
            assert "secret file" in r.content, (n, r.content)
    listing = ex.run("list_files", {}).content.splitlines()
    assert not set(listing) & set(SECRET_FILES), listing
    assert "hunter2" not in ex.run("find_references", {"name": "DB_PASSWORD"}).content
    assert ex.run("find_references", {"name": "DB_PASSWORD", "path": ".env"}).error
    # Ordinary names that merely contain the words stay readable.
    (tree / "environment.py").write_text("E = 1\n")
    (tree / "keys.py").write_text("K = 1\n")
    assert not ex.run("read_file_range", {"path": "environment.py"}).error
    assert not ex.run("read_file_range", {"path": "keys.py"}).error


def test_extended_scrub_patterns():
    """I2(b): explorer-only patterns; the default scrub is unchanged."""
    from aegis.inference.scrub import scrub
    cases = {
        "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY\n": "wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLEKEY",
        "DB_PASSWORD=s3cretpw99\n": "s3cretpw99",
        "DB_PASSWORD=s3cretpw99\r\nX=1\r\n": "s3cretpw99",
        "export GITHUB_TOKEN=abcdefgh12345678\n": "abcdefgh12345678",
        "  api_key: 1234567890abcdef\n": "1234567890abcdef",
        "auth_token = zzzz1234zzzz\n": "zzzz1234zzzz",
        "client_secret: Xy9_aa-bb.cc\n": "Xy9_aa-bb.cc",
        "DATABASE_URL=postgres://app:s3cretpw@db.internal:5432/app\n": "s3cretpw",
        "see https://bob:hunter2hunter2@example.com/x\n": "hunter2hunter2",
    }
    for text, secret in cases.items():
        out, n = scrub(text, extended=True)
        assert secret not in out and n == 1, (text, out)
        assert scrub(text) == (text, 0)  # the default (single-shot) scrub is unchanged
    for code in ("TOKEN_TTL = 3600\n", "api_key = get_key()\n", 'token = os.environ["T"]\n',
                 "password = self.password_value\n", "author: JohnSmithJunior\n",
                 "TOKEN_URL = https://example.com/oauth/token\n", "auth_header = make_header(user, pw)\n",
                 "secret_len: 4\n", "        self._secret = cookie_secret\n", "        self._secret = cookie_secret\r\n", "token_kind: bearer_v2\n", "def sign(payload):\n    return self._ed.sign(payload)\n"):
        assert scrub(code, extended=True) == (code, 0), code


def test_explorer_redacts_bare_secrets(tree):
    (tree / "settings.ini").write_text("[db]\npassword = hunter2hunter2\nurl = mysql://u:pw123456@h/db\n")
    r = Explorer(str(tree)).run("read_file_range", {"path": "settings.ini"})
    assert "hunter2" not in r.content and "pw123456" not in r.content and r.redactions == 2


def test_tool_body_exception_is_a_tool_error(tree):
    """I4(a): a lone surrogate or any unexpected exception becomes an error result, never an exception."""
    ex = Explorer(str(tree))
    for args in ({"path": "\ud800"}, {"path": "a/\udcff.py"}):
        r = ex.run("read_file_range", args)
        assert r.error, args
    assert ex.run("find_references", {"name": "\ud800"}).error in (True, False)
    assert ex.run("list_files", {"glob": "\ud800*"}) is not None
    assert ex.run("nope\ud800", {}).error

    def boom(**kw):
        raise RuntimeError("secret detail")
    ex._list_files = boom
    r = ex.run("list_files", {})
    assert r.error and "secret detail" not in r.content


def test_secret_named_directory_refused_by_direct_path(tmp_path):
    """A secret-named directory is hidden from listings and refused by direct path too (every part is checked)."""
    (tmp_path / "credentials").mkdir()
    (tmp_path / "credentials" / "prod.json").write_text('{"k": "v"}\n')
    (tmp_path / "certs.pem").mkdir()
    (tmp_path / "certs.pem" / "README").write_text("inner\n")
    ex = Explorer(str(tmp_path))
    for p in ("credentials/prod.json", "./credentials/prod.json", "certs.pem/README"):
        assert ex.run("read_file_range", {"path": p}).error, p
    assert ex.run("find_references", {"name": "k", "path": "credentials"}).error
    assert ex.run("list_files", {}).content == ""


def _copy_back(tree):
    """Replace the tree with a fresh copy of itself (new inodes), as the orchestrator's restores do."""
    import shutil
    snap = str(tree) + ".snap"
    shutil.copytree(tree, snap)
    shutil.rmtree(tree)
    shutil.copytree(snap, tree)
    shutil.rmtree(snap)


def test_denied_identity_layer_refuses_without_any_name_match(tmp_path):
    """C1 residual: denied paths are refused and hidden by file identity, not only by name. With the name layer
    switched off, the identity layer alone refuses the denied file, the denied dir and everything under it, and it
    still does after the tree is replaced with a fresh copy (new inodes)."""
    tree = tmp_path / "tree"
    (tree / "linkdir" / "sub").mkdir(parents=True)
    (tree / "link.txt").write_text("OUTSIDE creds\n")
    (tree / "linkdir" / "inner.txt").write_text("OUTSIDE creds\n")
    (tree / "linkdir" / "sub" / "deep.txt").write_text("OUTSIDE creds\n")
    (tree / "ok.py").write_text("creds = 1\n")
    ex = Explorer(str(tree), denied=frozenset({"link.txt", "linkdir"}))
    ex.denied = frozenset()  # bypass every name check: only identity is left

    def check():
        for p in ("link.txt", "linkdir/inner.txt", "linkdir/sub/deep.txt", "linkdir/sub/../inner.txt"):
            r = ex.run("read_file_range", {"path": p})
            assert r.error and "OUTSIDE" not in r.content, p
        assert ex.run("list_files", {}).content.splitlines() == ["ok.py"]
        refs = ex.run("find_references", {"name": "creds"}).content
        assert "OUTSIDE" not in refs and "ok.py:1:" in refs
        for p in ("linkdir", "linkdir/sub"):
            r = ex.run("find_references", {"name": "creds", "path": p})
            assert r.error or "OUTSIDE" not in r.content, p
    check()
    _copy_back(tree)
    check()


def test_name_checks_are_nfc_normalized():
    """C1 residual: every name check agrees across Unicode normalization forms (NFC then casefold)."""
    import unicodedata
    from aegis.remediate import explore
    nfc = unicodedata.normalize("NFC", "Café.txt")
    nfd = unicodedata.normalize("NFD", "Café.txt")
    assert nfc != nfd
    ex = Explorer("/nonexistent-root", denied=frozenset({nfc}))
    for p in (nfc, nfd, nfd.upper(), nfc + "/x"):
        assert ex._blocked(p) == "path refused", p
    ex = Explorer("/nonexistent-root", denied=frozenset({nfd}))
    assert ex._blocked(nfc) == "path refused"
    assert explore._fold(nfd) == explore._fold(nfc.upper())
