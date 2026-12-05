import hashlib, json, os, shutil, subprocess, sys
import pytest
from pqcrypto.sign import ml_dsa_65
from aegis import keystore, signing
from aegis.attest import canonical_json
from aegis.fleet import ledger as L
from aegis.fleet import operator_key as ok
from aegis.fleet.manifest import Fleet, graph_sha3

PASS = "correct horse battery"
ACTOR = "tester/cli"
WORKTREE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _fleet(writers, operators, name="f"):
    return Fleet(version=1, name=name, defaults={}, services={}, trust=(),
                 ledger={"writers": list(writers), "operators": list(operators)})


@pytest.fixture
def env(tmp_path, monkeypatch):
    """Temp AEGIS_HOME with a writer key and an operator key; the prompt seam always answers PASS."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("AEGIS_HOME", str(home))
    writer_fp = signing.keygen()
    prompts = []
    def fake(label):
        prompts.append(label)
        return PASS
    monkeypatch.setattr(ok, "_prompt", fake)
    op_fp = ok.keygen()
    prompts.clear()
    fleet_dir = tmp_path / "fleet"
    fleet_dir.mkdir()
    return {"home": home, "dir": str(fleet_dir), "path": fleet_dir / L.LEDGER_FILE, "writer": writer_fp,
            "op": op_fp, "fleet": _fleet([writer_fp], [op_fp]), "prompts": prompts}


def _genesis(env):
    L.init_genesis(env["dir"], env["fleet"], ACTOR)
    return L.Ledger(env["dir"], env["fleet"])


def _raw(env):
    return json.loads(env["path"].read_text())


def _put(env, entries):
    env["path"].write_text(json.dumps(entries))


def _forge(entries, kind, data, pk, sk, **override):
    """A correctly chained, hashed and signed entry signed by (pk, sk); `override` injects the defect under test."""
    e = {"seq": len(entries), "at_utc": keystore.now(), "actor": ACTOR, "kind": kind, "data": data,
         "prev_sha3": entries[-1]["entry_sha3"] if entries else L.GENESIS_PREV,
         "signer_fp": keystore.fp(pk), "public_key_b64": keystore.b64(pk)}
    e.update(override)
    e["entry_sha3"] = hashlib.sha3_256(canonical_json(e)).hexdigest()
    e["signature_b64"] = keystore.b64(ml_dsa_65.sign(sk, L.DOMAIN + e["entry_sha3"].encode()))
    return e


def test_genesis_and_append_verify(env):
    led = _genesis(env)
    assert len(env["prompts"]) == 1
    g = led.entries()[0]
    assert g["seq"] == 0 and g["kind"] == "genesis" and g["signer_fp"] == env["op"]
    assert g["data"] == {"fleet": "f", "writers": [env["writer"]], "operators": [env["op"]],
                         "ledger_sha3": L.ledger_table_sha3(env["fleet"]), "graph_sha3": graph_sha3(env["fleet"])}
    w = led.append("edge_suggested", {"signer": "a", "verifier": "b"}, ACTOR)
    assert w["signer_fp"] == env["writer"] and len(env["prompts"]) == 1
    o = led.append("mode_confirmed", {"mode": "pqc", "manual": False, "peer_keys": []}, ACTOR)
    assert o["signer_fp"] == env["op"] and len(env["prompts"]) == 2
    assert [e["seq"] for e in led.entries()] == [0, 1, 2]
    assert set(o) == {"seq", "at_utc", "actor", "kind", "data", "prev_sha3", "signer_fp", "public_key_b64",
                      "entry_sha3", "signature_b64"}
    assert o["prev_sha3"] == w["entry_sha3"]
    led.verify()


def test_empty_ledger_and_genesis_refusals(env):
    led = L.Ledger(env["dir"], env["fleet"])
    assert led.entries() == []
    with pytest.raises(L.LedgerError, match="no genesis"):
        led.verify()
    with pytest.raises(L.LedgerError, match="no genesis"):
        led.append("hold", {}, ACTOR)
    with pytest.raises(L.LedgerError, match="not in its own operators"):
        L.init_genesis(env["dir"], _fleet([env["writer"]], ["ab" * 32]), ACTOR)
    assert not env["path"].exists() and env["prompts"] == []
    _genesis(env)
    with pytest.raises(L.LedgerError, match="already exists"):
        L.init_genesis(env["dir"], env["fleet"], ACTOR)
    with pytest.raises(L.LedgerError, match="init_genesis"):
        led.append("genesis", {}, ACTOR)
    with pytest.raises(L.LedgerError, match="unknown kind"):
        led.append("bogus", {}, ACTOR)


def _rehash_and_sign_with_writer(entry):
    pk, sk = signing.load_keypair()
    entry["signer_fp"], entry["public_key_b64"] = keystore.fp(pk), keystore.b64(pk)
    body = {k: v for k, v in entry.items() if k not in ("entry_sha3", "signature_b64")}
    entry["entry_sha3"] = hashlib.sha3_256(canonical_json(body)).hexdigest()
    entry["signature_b64"] = keystore.b64(ml_dsa_65.sign(sk, L.DOMAIN + entry["entry_sha3"].encode()))


def _edit(es):
    es[2]["data"]["signer"] = "evil"


def _edit_rehash(es):
    es[2]["data"]["signer"] = "evil"
    body = {k: v for k, v in es[2].items() if k not in ("entry_sha3", "signature_b64")}
    es[2]["entry_sha3"] = hashlib.sha3_256(canonical_json(body)).hexdigest()


def _delete(es):
    del es[2]


def _swap(es):
    es[1], es[2] = es[2], es[1]


def _relink(es):
    es[2]["prev_sha3"] = es[0]["entry_sha3"]
    _rehash_and_sign_with_writer(es[2])


def _renumber_after_delete(es):
    del es[2]
    es[2]["seq"] = 2
    _rehash_and_sign_with_writer(es[2])


@pytest.mark.parametrize("mutate,msg", [
    (_edit, "seq 2: entry_sha3 does not recompute"),
    (_edit_rehash, "seq 2: signature does not verify"),
    (_delete, "seq 2: seq is 3, expected 2"),
    (_swap, "seq 1: seq is 2, expected 1"),
    (_relink, "seq 2: prev_sha3 does not link"),
    (_renumber_after_delete, "seq 2: prev_sha3 does not link"),
], ids=["edit", "edit-rehash", "delete", "swap", "relink", "renumber-after-delete"])
def test_edit_delete_reorder_detected(env, mutate, msg):
    led = _genesis(env)
    for i in range(3):
        led.append("edge_suggested", {"signer": f"s{i}", "verifier": "v"}, ACTOR)
    led.verify()
    es = _raw(env)
    mutate(es)
    _put(env, es)
    with pytest.raises(L.LedgerError, match=msg):
        led.verify()


def test_operator_kind_signed_by_writer_rejected(env):
    led = _genesis(env)
    pk, sk = signing.load_keypair()
    es = _raw(env)
    es.append(_forge(es, "mode_confirmed", {"mode": "pqc", "manual": False, "peer_keys": []}, pk, sk))
    _put(env, es)
    with pytest.raises(L.LedgerError, match="seq 1: mode_confirmed is an operator kind but signer .* is not in "
                                            "operators"):
        led.verify()


def test_writer_kind_signed_by_untrusted_key_rejected(env):
    led = _genesis(env)
    pk, sk = ml_dsa_65.keygen()
    es = _raw(env)
    es.append(_forge(es, "edge_suggested", {"signer": "a", "verifier": "b"}, pk, sk))
    _put(env, es)
    with pytest.raises(L.LedgerError, match="seq 1: edge_suggested is a writer kind but signer .* is not in writers"):
        led.verify()
    # signer_fp that lies about the public key
    es = es[:1]
    es.append(_forge(es, "edge_suggested", {}, pk, sk, signer_fp=env["writer"]))
    _put(env, es)
    with pytest.raises(L.LedgerError, match="seq 1: signer_fp does not match public_key_b64"):
        led.verify()
    # the writer key itself is refused by append when the manifest does not trust it
    _put(env, es[:1])
    no_writers = _fleet([], [env["op"]])
    L.trust_update(env["dir"], no_writers, ACTOR)
    before = env["path"].read_bytes()
    with pytest.raises(L.LedgerError, match="writer key .* is not in the current writers"):
        L.Ledger(env["dir"], no_writers).append("hold", {}, ACTOR)
    assert env["path"].read_bytes() == before


def test_ledger_table_edit_detected(env):
    _genesis(env)
    edited = _fleet([env["writer"]], [env["op"], "cd" * 32])
    led = L.Ledger(env["dir"], edited)
    with pytest.raises(L.LedgerError, match=r"manifest \[ledger\] table does not match .*seq 0"):
        led.verify()
    before = env["path"].read_bytes()
    with pytest.raises(L.LedgerError, match=r"manifest \[ledger\] table"):
        led.append("hold", {}, ACTOR)
    assert env["path"].read_bytes() == before
    with pytest.raises(L.LedgerError, match="fleet name"):
        L.Ledger(env["dir"], _fleet([env["writer"]], [env["op"]], name="other")).verify()


def test_trust_update_requires_current_operator(env, tmp_path, monkeypatch):
    _genesis(env)
    old = env["fleet"]
    pk2, sk2 = ml_dsa_65.keygen()
    fp2 = keystore.fp(pk2)
    # 1. the operator hand-edits the manifest (every command refuses), then a recorded operator signs the update
    new = _fleet([env["writer"], fp2], [env["op"]])
    with pytest.raises(L.LedgerError, match=r"manifest \[ledger\] table"):
        L.Ledger(env["dir"], new).verify()
    e = L.trust_update(env["dir"], new, ACTOR)
    assert e["kind"] == "trust_update" and e["data"]["ledger_sha3"] == L.ledger_table_sha3(new)
    assert env["prompts"] == ["Operator passphrase: "] * 2  # genesis + trust update
    L.Ledger(env["dir"], new).verify()
    with pytest.raises(L.LedgerError, match=r"manifest \[ledger\] table"):
        L.Ledger(env["dir"], old).verify()
    es = _raw(env)
    es.append(_forge(es, "pr_opened", {"service": "a"}, pk2, sk2))  # trust set in force now includes fp2
    _put(env, es)
    L.Ledger(env["dir"], new).verify()
    # 2. a raw trust_update signed by a key that lists itself as operator is rejected
    selfgrant = _fleet([env["writer"], fp2], [env["op"], fp2])
    forged = es + [_forge(es, "trust_update", L._trust_data(selfgrant), pk2, sk2)]
    _put(env, forged)
    with pytest.raises(L.LedgerError, match="seq 3: trust_update is an operator kind but signer .* is not in "
                                            "operators"):
        L.Ledger(env["dir"], selfgrant).verify()
    _put(env, es)
    # 3. an operator key listed only in the NEW manifest (not the recorded operators) is refused before it prompts
    home2 = tmp_path / "home2"
    home2.mkdir()
    monkeypatch.setenv("AEGIS_HOME", str(home2))
    op2 = ok.keygen()
    env["prompts"].clear()
    newer = _fleet([env["writer"], fp2], [env["op"], op2])
    before = env["path"].read_bytes()
    with pytest.raises(L.LedgerError, match="operator key .* is not in the current operators"):
        L.trust_update(env["dir"], newer, ACTOR)
    assert env["prompts"] == [] and env["path"].read_bytes() == before
    # 4. a trust_update cannot bypass a broken chain, even when signed by a recorded operator
    monkeypatch.setenv("AEGIS_HOME", str(env["home"]))
    broken = _raw(env)
    broken[2]["data"]["service"] = "evil"
    _put(env, broken)
    before = env["path"].read_bytes()
    with pytest.raises(L.LedgerError, match="seq 2: entry_sha3 does not recompute"):
        L.trust_update(env["dir"], newer, ACTOR)
    assert env["prompts"] == [] and env["path"].read_bytes() == before


def test_trust_data_hash_must_match_lists(env):
    led = _genesis(env)
    es = _raw(env)
    es[0]["data"]["writers"] = []
    _rehash_and_sign_with_writer(es[0])  # hash recomputes, signature valid, but not by an operator
    _put(env, es)
    with pytest.raises(L.LedgerError, match="seq 0: ledger_sha3 does not match the recorded writers/operators"):
        led.verify()


def test_append_verifies_first(env):
    led = _genesis(env)
    led.append("hold", {"service": "a"}, ACTOR)
    es = _raw(env)
    es[1]["data"]["service"] = "b"
    _put(env, es)
    before = env["path"].read_bytes()
    with pytest.raises(L.LedgerError, match="seq 1: entry_sha3 does not recompute"):
        led.append("hold", {"service": "c"}, ACTOR)
    assert env["path"].read_bytes() == before
    assert sorted(os.listdir(env["dir"])) == [L.LEDGER_FILE, L.LOCK_FILE]


_CHILD = """
import sys
from aegis.fleet import ledger as L
from aegis.fleet.manifest import Fleet
fleet_dir, writer, op, tag = sys.argv[1:]
fleet = Fleet(version=1, name="f", defaults={}, services={}, trust=(),
              ledger={"writers": [writer], "operators": [op]})
led = L.Ledger(fleet_dir, fleet)
for i in range(20):
    led.append("pr_opened", {"proc": tag, "i": i}, "tester/mcp")
"""


def test_concurrent_append_serialised(env):
    led = _genesis(env)
    child_env = {**os.environ, "AEGIS_HOME": str(env["home"]), "PYTHONPATH": WORKTREE}
    procs = [subprocess.Popen([sys.executable, "-c", _CHILD, env["dir"], env["writer"], env["op"], tag],
                              env=child_env, cwd=WORKTREE, stderr=subprocess.PIPE)
             for tag in ("a", "b")]
    for p in procs:
        _, err = p.communicate(timeout=120)
        assert p.returncode == 0, err.decode()[-2000:]
    led.verify()
    es = led.entries()
    assert len(es) == 41
    assert sorted((e["data"]["proc"], e["data"]["i"]) for e in es[1:]) == sorted(
        (t, i) for t in "ab" for i in range(20))


def test_verify_during_concurrent_appends_never_reports_rollback(env):
    """verify() takes the fleet lock: reading the file, then the anchor a concurrent append already advanced, would
    otherwise look like truncation."""
    led = _genesis(env)
    child_env = {**os.environ, "AEGIS_HOME": str(env["home"]), "PYTHONPATH": WORKTREE}
    p = subprocess.Popen([sys.executable, "-c", _CHILD, env["dir"], env["writer"], env["op"], "a"],
                         env=child_env, cwd=WORKTREE, stderr=subprocess.PIPE)
    seen = 0
    while p.poll() is None:
        entries, _ = led.verify()
        seen = max(seen, len(entries))
    _, err = p.communicate(timeout=120)
    assert p.returncode == 0, err.decode()[-2000:]
    entries, _ = led.verify()
    assert len(entries) == 21 and seen >= 1


BEHIND = r"ledger is behind its last-seen head \(seq {}\)"


@pytest.mark.parametrize("drop", [1, 3])
def test_tail_truncation_refused(env, drop):
    led = _genesis(env)
    for i in range(5):
        led.append("hold", {"i": i}, ACTOR)
    led.verify()
    anchor = env["home"] / L.ANCHOR_DIR / f"{led.entries()[0]['entry_sha3']}.json"
    assert json.loads(anchor.read_text()) == {"seq": 5, "entry_sha3": led.entries()[5]["entry_sha3"]}
    assert anchor.stat().st_mode & 0o777 == 0o600
    _put(env, _raw(env)[:-drop])
    with pytest.raises(L.LedgerError, match=BEHIND.format(5)):
        led.verify()


def test_rollback_of_trust_update_refused(env):
    _genesis(env)
    old = env["fleet"]
    revoked = _fleet([], [env["op"]])  # revoke the writer key
    L.trust_update(env["dir"], revoked, ACTOR)
    L.Ledger(env["dir"], revoked).verify()
    _put(env, _raw(env)[:1])  # drop the trust_update, revert the manifest
    with pytest.raises(L.LedgerError, match=BEHIND.format(1)):
        L.Ledger(env["dir"], old).verify()


def test_truncate_then_append_refused_before_writing(env):
    led = _genesis(env)
    led.append("hold", {"i": 0}, ACTOR)
    led.append("edge_confirmed", {"signer": "a", "verifier": "b"}, ACTOR)  # an operator fact
    _put(env, _raw(env)[:2])
    before = env["path"].read_bytes()
    with pytest.raises(L.LedgerError, match=BEHIND.format(2)):
        led.append("hold", {"i": 1}, ACTOR)
    assert env["path"].read_bytes() == before


def test_anchor_never_moves_backwards_and_fresh_home_accepts(env, tmp_path, monkeypatch):
    led = _genesis(env)
    led.append("hold", {"i": 0}, ACTOR)
    full = _raw(env)
    _put(env, full[:1])
    with pytest.raises(L.LedgerError, match=BEHIND.format(1)):
        led.verify()
    fresh = tmp_path / "fresh"
    fresh.mkdir()
    monkeypatch.setenv("AEGIS_HOME", str(fresh))
    led.verify()  # no anchor here: first sight, accepted and written
    assert json.loads((fresh / L.ANCHOR_DIR / f"{full[0]['entry_sha3']}.json").read_text())["seq"] == 0
    monkeypatch.setenv("AEGIS_HOME", str(env["home"]))
    _put(env, full)
    led.verify()
    anchor = env["home"] / L.ANCHOR_DIR / f"{full[0]['entry_sha3']}.json"
    assert json.loads(anchor.read_text())["seq"] == 1


def test_duplicate_json_keys_rejected(env):
    led = _genesis(env)
    text = env["path"].read_text().replace('"actor": ', '"actor": "x", "actor": ', 1)
    env["path"].write_text(text)
    with pytest.raises(L.LedgerError, match="duplicate key 'actor'"):
        led.verify()


@pytest.mark.parametrize("bad", [float("nan"), float("inf"), -float("inf")])
def test_non_finite_floats_rejected_on_append(env, bad):
    led = _genesis(env)
    before = env["path"].read_bytes()
    with pytest.raises(L.LedgerError, match="non-finite"):
        led.append("hold", {"x": [bad]}, ACTOR)
    assert env["path"].read_bytes() == before


@pytest.mark.parametrize("literal", ["NaN", "Infinity", "-Infinity", "1e999"])
def test_non_finite_floats_rejected_on_read(env, literal):
    led = _genesis(env)
    led.append("hold", {"x": 1}, ACTOR)
    text = env["path"].read_text().replace('"x": 1', f'"x": {literal}', 1)
    env["path"].write_text(text)
    with pytest.raises(L.LedgerError, match="non-finite"):
        led.verify()


def test_trust_data_empty_operators_rejected(env):
    _genesis(env)
    before = env["path"].read_bytes()
    with pytest.raises(L.LedgerError, match="seq 1: trust_update operators must not be empty"):
        L.trust_update(env["dir"], _fleet([env["writer"]], []), ACTOR)
    assert env["path"].read_bytes() == before


# ---------------------------------------------------------------- genesis pin (final review, Critical 1)

def _replace_ledger(env, name="f"):
    """The attack: a raw ML-DSA key joins [ledger] next to the real operator, the ledger is deleted and a new
    genesis is signed by the raw key. Returns the attacker's manifest."""
    pk2, sk2 = ml_dsa_65.keygen()
    evil = _fleet([env["writer"]], [env["op"], keystore.fp(pk2)], name=name)
    env["path"].unlink()
    _put(env, [_forge([], "genesis", {"fleet": name, **L._trust_data(evil)}, pk2, sk2)])
    return evil


def _pin_files(env):
    d = env["home"] / L.PIN_DIR
    return sorted(p.name for p in d.iterdir() if p.suffix == ".json") if d.exists() else []


@pytest.mark.parametrize("name", ["f", "renamed"])
def test_replacement_ledger_refused_on_a_pinned_machine(env, name):
    led = _genesis(env)
    led.append("hold", {"i": 0}, ACTOR)
    (pin,) = _pin_files(env)
    rec = json.loads((env["home"] / L.PIN_DIR / pin).read_text())
    assert rec["genesis_sha3"] == led.entries()[0]["entry_sha3"] and rec["operators"] == [env["op"]]
    assert rec["fleet_dir"] == os.path.realpath(env["dir"]) and env["op"] in rec["operator_keys"]
    assert (env["home"] / L.PIN_DIR / pin).stat().st_mode & 0o777 == 0o600
    evil = _replace_ledger(env, name)
    L.verify_chain(_raw(env))  # self-consistent: the chain alone cannot tell
    with pytest.raises(L.LedgerError, match="genesis differs from the one pinned"):
        L.Ledger(env["dir"], evil).verify()
    before = env["path"].read_bytes()
    with pytest.raises(L.LedgerError, match="genesis differs from the one pinned"):
        L.Ledger(env["dir"], evil).append("hold", {"i": 1}, ACTOR)
    assert env["path"].read_bytes() == before and len(_pin_files(env)) == 1
    env["path"].unlink()
    with pytest.raises(L.LedgerError, match="missing or empty .* pinned genesis"):
        L.Ledger(env["dir"], evil).verify()
    env["path"].write_text("")
    with pytest.raises(L.LedgerError, match="missing or empty .* pinned genesis"):
        L.Ledger(env["dir"], evil).verify()


def test_rebuilt_ledger_needs_repin_by_a_pinned_operator(env):
    _genesis(env)
    env["path"].unlink()
    L.init_genesis(env["dir"], env["fleet"], ACTOR)  # a legitimate rebuild by the same operator
    led = L.Ledger(env["dir"], env["fleet"])
    assert not L.pin_matches(env["dir"], led.entries())
    with pytest.raises(L.LedgerError, match="genesis differs from the one pinned"):
        led.verify()
    env["prompts"].clear()
    r = L.repin(env["dir"], env["fleet"])
    assert r["repinned"] and r["signer_fp"] == env["op"] and env["prompts"] == ["Operator passphrase: "]
    led.verify()
    (pin,) = _pin_files(env)
    assert json.loads((env["home"] / L.PIN_DIR / pin).read_text())["genesis_sha3"] == led.entries()[0]["entry_sha3"]
    env["prompts"].clear()
    assert L.repin(env["dir"], env["fleet"])["repinned"] is False and env["prompts"] == []  # already pinned


def test_repin_by_a_key_not_in_the_pinned_operators_refused(env, tmp_path, monkeypatch):
    _genesis(env)
    pins_before = {p: (env["home"] / L.PIN_DIR / p).read_bytes() for p in _pin_files(env)}
    # the attacker's own sealed operator key, listed in the replacement genesis, with this machine's pins
    home2 = tmp_path / "home2"
    shutil.copytree(env["home"] / L.PIN_DIR, home2 / L.PIN_DIR)
    monkeypatch.setenv("AEGIS_HOME", str(home2))
    signing.keygen()
    op2 = ok.keygen()
    evil = _fleet([env["writer"]], [env["op"], op2])
    env["path"].unlink()
    L.init_genesis(env["dir"], evil, ACTOR)
    env["prompts"].clear()
    with pytest.raises(L.LedgerError, match=f"operator key {op2} is not among the operators pinned"):
        L.repin(env["dir"], evil)
    assert env["prompts"] == []
    assert {p: (home2 / L.PIN_DIR / p).read_bytes() for p in _pin_files({"home": home2})} == pins_before
    with pytest.raises(L.LedgerError, match="genesis differs from the one pinned"):
        L.Ledger(env["dir"], evil).verify()


# ---------------------------------------------------------------- symlinked fleet directory (re-review)

def _forged_dir(env, where):
    """A replacement ledger (raw key next to the real operator) in directory `where`; returns its manifest."""
    pk2, sk2 = ml_dsa_65.keygen()
    evil = _fleet([env["writer"]], [env["op"], keystore.fp(pk2)])
    (where / L.LEDGER_FILE).write_text(json.dumps([_forge([], "genesis", {"fleet": "f", **L._trust_data(evil)},
                                                          pk2, sk2)]))
    return evil


def test_symlink_swap_of_the_fleet_dir_refused(env, tmp_path):
    """Reviewer's probe: mv fleet fleet-old; ln -s elsewhere fleet; forged genesis listing the real operator."""
    led = _genesis(env)
    led.append("hold", {"i": 0}, ACTOR)
    real = env["dir"]
    os.rename(real, real + "-old")
    new = tmp_path / "elsewhere"
    new.mkdir()
    os.symlink(str(new), real)  # the same path the operator types
    evil = _forged_dir(env, new)
    with pytest.raises(L.LedgerError, match="genesis differs from the one pinned|symlink"):
        L.Ledger(real, evil).verify()
    with pytest.raises(L.LedgerError, match="genesis differs from the one pinned|symlink"):
        L.Ledger(real, evil).append("hold", {"i": 1}, ACTOR)
    pk2_led = json.loads((new / L.LEDGER_FILE).read_text())
    assert len(pk2_led) == 1  # nothing appended


def test_retargeted_fleet_dir_symlink_refused_until_repin(env, tmp_path):
    a, b = tmp_path / "target-a", tmp_path / "target-b"
    a.mkdir()
    link = tmp_path / "fleet-link"
    os.symlink(str(a), link)
    L.init_genesis(str(link), env["fleet"], ACTOR)  # first sight through a symlink: the mapping is pinned
    led = L.Ledger(str(link), env["fleet"])
    led.verify()
    rec = json.loads((env["home"] / L.PIN_DIR / _pin_files(env)[0]).read_text())
    assert rec["fleet_path"] == str(link) and rec["fleet_dir"] == os.path.realpath(a)
    b.mkdir()
    evil = _forged_dir(env, b)
    os.unlink(link)
    os.symlink(str(b), link)
    with pytest.raises(L.LedgerError, match="symlink whose target is not the one pinned"):
        L.Ledger(str(link), evil).verify()
    # a legitimate move (same ledger, new target) needs a pinned operator's repin
    shutil.copy(a / L.LEDGER_FILE, b / L.LEDGER_FILE)
    with pytest.raises(L.LedgerError, match="symlink whose target is not the one pinned"):
        led.verify()
    env["prompts"].clear()
    assert L.repin(str(link), env["fleet"])["repinned"] and env["prompts"] == ["Operator passphrase: "]
    led.verify()


def test_symlinked_ledger_file_refused(env, tmp_path):
    led = _genesis(env)
    elsewhere = tmp_path / "ledger-copy.json"
    shutil.copy(env["path"], elsewhere)
    env["path"].unlink()
    os.symlink(str(elsewhere), env["path"])
    with pytest.raises(L.LedgerError, match="fleet-state.json in the fleet directory is a symlink"):
        led.verify()
