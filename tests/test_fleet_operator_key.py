import io, json, os, stat
import pytest
from aegis import keystore
from aegis.fleet import operator_key as ok

PASS = "correct horse battery"


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_HOME", str(tmp_path))
    return tmp_path


def _answers(monkeypatch, *values):
    """Replace the prompt seam; returns the list of labels it was asked with."""
    seq, asked = list(values), []
    def fake(label):
        asked.append(label)
        return seq.pop(0)
    monkeypatch.setattr(ok, "_prompt", fake)
    return asked


def _key_path(home):
    return home / ok.KEY_FILE


def _rewrite(home, mutate):
    p = _key_path(home)
    rec = json.loads(p.read_text())
    mutate(rec)
    os.chmod(p, 0o600)
    p.write_text(json.dumps(rec))


def _flip_b64(s):
    b = bytearray(keystore.unb64(s))
    b[len(b) // 2] ^= 0x01
    return keystore.b64(b)


def test_keygen_seals_and_signs(home, monkeypatch):
    captured = {}
    real_ml = ok._ml
    class Spy:
        def keygen(self):
            pk, sk = real_ml().keygen()
            captured["sk"] = bytes(sk)
            return pk, sk
        def __getattr__(self, name):
            return getattr(real_ml(), name)
    monkeypatch.setattr(ok, "_ml", lambda: Spy())
    _answers(monkeypatch, PASS, PASS)
    fpr = ok.keygen()
    monkeypatch.setattr(ok, "_ml", real_ml)

    p = _key_path(home)
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    raw = p.read_bytes()
    sk = captured["sk"]
    assert sk not in raw
    assert keystore.b64(sk).encode() not in raw
    rec = json.loads(raw)
    assert "secret_key" not in rec
    assert rec["algorithm"] == "ML-DSA-65"
    assert rec["kdf"] == {"name": "scrypt", "n": 131072, "r": 8, "p": 1, "salt": rec["kdf"]["salt"]}
    assert rec["aead"]["name"] == "AES-256-GCM"
    assert fpr == rec["key_id"] == keystore.fp(ok.public_key()) == ok.fingerprint()

    _answers(monkeypatch, PASS)
    got_fp, sig_b64 = ok.sign(b"m")
    assert got_fp == fpr
    ok._ml().verify(ok.public_key(), b"m", keystore.unb64(sig_b64))  # raises on failure


def test_wrong_passphrase_fails(home, monkeypatch):
    _answers(monkeypatch, PASS, PASS)
    ok.keygen()
    _answers(monkeypatch, "wrong passphrase!!")
    with pytest.raises(ok.OperatorKeyError) as e:
        ok.sign(b"m")
    assert str(e.value) == "wrong passphrase or tampered key file"
    assert "wrong passphrase!!" not in str(e.value)


def test_refuses_without_tty(home, monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO(PASS + "\n" + PASS + "\n"))
    with pytest.raises(ok.OperatorKeyError) as e:
        ok.keygen()
    assert str(e.value) == "operator commands need an interactive terminal"
    assert not _key_path(home).exists()


def test_env_vars_never_supply_the_passphrase(home, monkeypatch):
    for var in ("AEGIS_OPERATOR_PASSPHRASE", "AEGIS_PASSPHRASE"):
        monkeypatch.setenv(var, PASS)
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    with pytest.raises(ok.OperatorKeyError, match="interactive terminal"):
        ok.keygen()
    assert not _key_path(home).exists()
    # With a prompt present, it is always asked: twice at keygen, once per sign (no caching).
    asked = _answers(monkeypatch, PASS, PASS)
    ok.keygen()
    assert len(asked) == 2
    for _ in range(2):
        asked = _answers(monkeypatch, PASS)
        ok.sign(b"m")
        assert len(asked) == 1


def test_keygen_refuses_overwrite(home, monkeypatch):
    _answers(monkeypatch, PASS, PASS)
    first = ok.keygen()
    asked = _answers(monkeypatch, PASS, PASS)
    with pytest.raises(FileExistsError):
        ok.keygen()
    assert asked == []  # refused before prompting
    assert ok.fingerprint() == first


def test_keygen_passphrase_mismatch_rejected(home, monkeypatch):
    _answers(monkeypatch, PASS, PASS + "x")
    with pytest.raises(ok.OperatorKeyError, match="do not match"):
        ok.keygen()
    assert not _key_path(home).exists()


def test_keygen_short_passphrase_rejected(home, monkeypatch):
    _answers(monkeypatch, "elevenchars", "elevenchars")
    with pytest.raises(ok.OperatorKeyError, match="at least 12"):
        ok.keygen()
    assert not _key_path(home).exists()


@pytest.mark.parametrize("mutate", [
    lambda r: r.__setitem__("secret_key_sealed", _flip_b64(r["secret_key_sealed"])),
    lambda r: r.__setitem__("key_id", ("0" if r["key_id"][0] != "0" else "1") + r["key_id"][1:]),
    lambda r: r["aead"].__setitem__("nonce", _flip_b64(r["aead"]["nonce"])),
    lambda r: r["kdf"].__setitem__("salt", _flip_b64(r["kdf"]["salt"])),
], ids=["secret_key_sealed", "key_id", "nonce", "salt"])
def test_tampered_record_fails(home, monkeypatch, mutate):
    _answers(monkeypatch, PASS, PASS)
    ok.keygen()
    _rewrite(home, mutate)
    _answers(monkeypatch, PASS)
    with pytest.raises(ok.OperatorKeyError):
        ok.sign(b"m")


def test_swapped_public_key_rejected(home, monkeypatch):
    _answers(monkeypatch, PASS, PASS)
    ok.keygen()
    other_pk, _ = ok._ml().keygen()
    _rewrite(home, lambda r: r.__setitem__("public_key", keystore.b64(other_pk)))
    with pytest.raises(ok.OperatorKeyError):
        ok.public_key()
    _answers(monkeypatch, PASS)
    with pytest.raises(ok.OperatorKeyError):
        ok.sign(b"m")


def test_weakened_kdf_params_rejected(home, monkeypatch):
    _answers(monkeypatch, PASS, PASS)
    ok.keygen()
    _rewrite(home, lambda r: r["kdf"].__setitem__("n", 2 ** 30))
    asked = _answers(monkeypatch, PASS)
    with pytest.raises(ok.OperatorKeyError):
        ok.sign(b"m")
    assert asked == []  # rejected before prompting or deriving


def test_cli_keygen_operator_and_show(home, monkeypatch, capsys):
    from aegis.cli import keygen_cmd
    _answers(monkeypatch, PASS, PASS)
    assert keygen_cmd(["operator"]) == 0
    fpr = ok.fingerprint()
    assert fpr in capsys.readouterr().out
    assert keygen_cmd(["--show"]) == 0
    assert f"operator key (ML-DSA-65) fingerprint: {fpr}" in capsys.readouterr().out


def test_cli_keygen_operator_error_is_clean(home, monkeypatch, capsys):
    from aegis.cli import keygen_cmd
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    assert keygen_cmd(["operator"]) == 1
    assert "operator commands need an interactive terminal" in capsys.readouterr().out
    assert not _key_path(home).exists()


def test_cli_keygen_all_excludes_operator(home, monkeypatch):
    from aegis.cli import keygen_cmd
    asked = _answers(monkeypatch)
    assert keygen_cmd(["all"]) == 0
    assert asked == []
    assert not _key_path(home).exists()


def test_key_id_is_bound_in_the_aead_aad(home, monkeypatch):
    _answers(monkeypatch, PASS, PASS)
    key_id = ok.keygen()
    rec = json.loads(_key_path(home).read_text())
    kek = ok._derive(PASS, keystore.unb64(rec["kdf"]["salt"]))
    nonce, sealed = keystore.unb64(rec["aead"]["nonce"]), keystore.unb64(rec["secret_key_sealed"])
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    assert AESGCM(kek).decrypt(nonce, sealed, ok._aad(key_id))
    other_pk, _ = ok._ml().keygen()
    other = keystore.fp(other_pk)
    with pytest.raises(InvalidTag):
        AESGCM(kek).decrypt(nonce, sealed, ok._aad(other))
    # a consistent (public_key, key_id) swap passes _load, and the AAD then refuses to unseal
    _rewrite(home, lambda r: r.update(public_key=keystore.b64(other_pk), key_id=other))
    assert ok.fingerprint() == other
    _answers(monkeypatch, PASS)
    with pytest.raises(ok.OperatorKeyError, match="wrong passphrase or tampered key file"):
        ok.sign(b"m")


def test_tty_but_getpass_fallback_warning_is_refused(home, monkeypatch):
    import getpass
    import warnings

    class TTY(io.StringIO):
        def isatty(self):
            return True

    def fallback(label):
        warnings.warn("Can not control echo on the terminal.", getpass.GetPassWarning)
        return PASS
    monkeypatch.setattr("sys.stdin", TTY(PASS + "\n"))
    monkeypatch.setattr(getpass, "getpass", fallback)
    with pytest.raises(ok.OperatorKeyError, match="interactive terminal"):
        ok._prompt("Operator passphrase: ")


def test_keygen_show_validates_the_operator_record(home, monkeypatch, capsys):
    from aegis.cli import keygen_cmd
    _answers(monkeypatch, PASS, PASS)
    ok.keygen()
    other_pk, _ = ok._ml().keygen()
    _rewrite(home, lambda r: r.__setitem__("public_key", keystore.b64(other_pk)))  # key_id no longer matches
    capsys.readouterr()
    assert keygen_cmd(["--show"]) == 0
    out = capsys.readouterr().out
    assert "operator key (ML-DSA-65): wrong passphrase or tampered key file" in out
    assert keystore.fp(other_pk) not in out
