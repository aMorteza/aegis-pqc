import json
import os
import stat

import pytest

from aegis.fleet.config_edit import set_key


def w(tmp_path, name, text):
    p = tmp_path / name
    p.write_text(text)
    return str(p)


def test_env(tmp_path):
    p = w(tmp_path, ".env", "A=1\n# c\nPQC_MODE=classical\nB=2\n")
    assert set_key(p, "PQC_MODE", "accept-both")
    assert open(p).read() == "A=1\n# c\nPQC_MODE=accept-both\nB=2\n"


def test_json(tmp_path):
    p = w(tmp_path, "c.json", json.dumps({"a": {"mode": "x", "n": 1}, "z": 2}, indent=2) + "\n")
    assert set_key(p, "a.mode", "hybrid-only")
    s = open(p).read()
    assert json.loads(s) == {"a": {"mode": "hybrid-only", "n": 1}, "z": 2}
    assert s.endswith("\n") and '\n  "a": {' in s


def test_toml_under_table_only(tmp_path):
    p = w(tmp_path, "c.toml", 'mode = "top"\n[pqc]\nname = "x"\nmode = "classical"  # note\n[other]\nmode = "o"\n')
    assert set_key(p, "pqc.mode", "accept-both")
    assert open(p).read() == 'mode = "top"\n[pqc]\nname = "x"\nmode = "accept-both"  # note\n[other]\nmode = "o"\n'


def test_yaml(tmp_path):
    p = w(tmp_path, "c.yaml", "a:\n  mode: x # c\n  n: 1\nb:\n  mode: y\n")
    assert set_key(p, "a.mode", "z")
    assert open(p).read() == 'a:\n  mode: "z" # c\n  n: 1\nb:\n  mode: y\n'


def test_ambiguous_yaml_returns_false(tmp_path):
    t = "a:\n  mode: x\n  mode: y\n"
    p = w(tmp_path, "c.yml", t)
    assert not set_key(p, "a.mode", "z")
    assert open(p).read() == t


def test_missing_key_returns_false(tmp_path):
    for name, t in (("c.json", '{"a": 1}\n'), ("c.toml", "a = 1\n"), ("c.yaml", "a: 1\n"), (".env", "A=1\n")):
        p = w(tmp_path, name, t)
        assert not set_key(p, "nope.k" if name != ".env" else "NOPE", "v")
        assert open(p).read() == t
    assert not set_key(str(tmp_path / "missing.json"), "a", "v")
    assert not os.path.exists(tmp_path / "missing.json")


@pytest.mark.parametrize("bad", ["a\nb", 'a"b', "a'b", "a#b", "a\\b"])
def test_bad_values_rejected(tmp_path, bad):
    t = "A=1\n"
    p = w(tmp_path, ".env", t)
    assert not set_key(p, "A", bad)
    assert open(p).read() == t


def test_unsupported_ext_and_mode_preserved(tmp_path):
    assert not set_key(w(tmp_path, "c.ini", "a=1\n"), "a", "v")
    p = w(tmp_path, "m.toml", 'k = "a"')
    os.chmod(p, 0o640)
    assert set_key(p, "k", "b")
    assert open(p).read() == 'k = "b"'
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o640


def test_yaml_block_scalar_and_parent_remainder(tmp_path):
    for t in ("a: |\n  mode: x\n", "a: foo\n  mode: x\n", "a:\n  mode: |\n    x\n",
              'a:\n  mode: "x\n    y"\n', "a:\n  mode: x\n    y\n"):
        p = w(tmp_path, "c.yaml", t)
        assert not set_key(p, "a.mode", "z"), t
        assert open(p).read() == t


def test_toml_multiline_delimiters(tmp_path):
    t = 'doc = """\nx \'\'\'\n[pqc]\nmode = "fake"\n"""\n[pqc]\nmode = "real"\n'
    p = w(tmp_path, "c.toml", t)
    assert set_key(p, "pqc.mode", "z")
    assert open(p).read() == t.replace('"real"', '"z"')


def test_symlinks_refused(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    (real / "c.json").write_text('{"a": "x"}\n')
    (tmp_path / "lnk").symlink_to(real)
    (tmp_path / "f.json").symlink_to(real / "c.json")
    assert not set_key(str(tmp_path / "lnk" / "c.json"), "a", "z")
    assert not set_key(str(tmp_path / "f.json"), "a", "z")
    assert json.loads((real / "c.json").read_text()) == {"a": "x"}


def test_env_inline_comment_kept(tmp_path):
    p = w(tmp_path, ".env", "A=1 # why\n")
    assert set_key(p, "A", "2")
    assert open(p).read() == "A=2 # why\n"
