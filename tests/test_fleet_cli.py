"""Task 9: `aegis fleet ...` and the dashboard fleet section."""
import json
import os
import subprocess
import sys

import pytest

from aegis import cli, keystore, signing
from aegis.dashboard import build_dashboard
from aegis.fleet import cli as fc
from aegis.fleet import operator_key as ok
from aegis.fleet.forge import FakeForge
from aegis.fleet.ledger import Ledger
from aegis.fleet.manifest import load

PASS = "correct horse battery"
ED = "a" * 64
ROOT = os.path.join(os.path.dirname(__file__), "..")


def _manifest(path, writer, operator, services=None):
    services = services or f'''[[service]]
id = "sig"
repo = "/nonexistent/sig.git"
language = "Go"
roles = ["signer"]
signer_ed25519_public_keys = ["{ED}"]
max_signature_lifetime = "1h"

[[service]]
id = "ver"
repo = "/nonexistent/ver.git"
language = "Go"
roles = ["verifier"]

[[trust]]
verifier = "ver"
signer = "sig"
'''
    path.write_text(f'version = 1\nfleet = "f"\n\n{services}\n[ledger]\nwriters = ["{writer}"]\noperators = ["{operator}"]\n')


@pytest.fixture
def env(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("AEGIS_HOME", str(home))
    writer = signing.keygen()
    monkeypatch.setattr(ok, "_prompt", lambda label: PASS)
    operator = ok.keygen()
    man = tmp_path / "aegis-fleet.toml"
    _manifest(man, writer, operator)
    fdir = tmp_path / "fleet"
    base = ["--manifest", str(man), "--fleet-dir", str(fdir)]

    def run(*args):
        return fc.main([args[0], *([args[1]] if args[0] in ("edge", "key", "trust") else []),
                        *args[(2 if args[0] in ("edge", "key", "trust") else 1):], *base])
    assert fc.main(["init", *base]) == 0
    return type("Env", (), {"run": staticmethod(run), "base": base, "fdir": fdir, "man": man, "home": home,
                            "writer": writer, "operator": operator})


def test_fleet_in_commands_table():
    assert list(cli.COMMANDS) == sorted(cli.COMMANDS)
    assert cli.COMMANDS["fleet"] == "aegis.fleet.cli:main"
    assert callable(cli._resolve(cli.COMMANDS["fleet"]))


def test_plan_json_shape(env, capsys):
    capsys.readouterr()
    assert env.run("plan", "--json") == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["fleet"] == "f" and doc["actions"]
    assert set(doc["actions"][0]) == {"service", "kind", "target_mode", "allowed", "blocked_by"}


def test_status_shows_violations_first(env, capsys):
    assert env.run("confirm", "sig", "sign-hybrid") == 0  # out of order: no key collected, verifier below accept-both
    capsys.readouterr()
    assert env.run("status") == 0
    out = capsys.readouterr().out
    assert out.startswith("VIOLATION sig:") and out.index("VIOLATION") < out.index("mode=")
    assert env.run("status", "--json") == 0
    doc = json.loads(capsys.readouterr().out)
    assert doc["violations"] and [s["id"] for s in doc["services"]] == ["sig", "ver"]
    assert next(s for s in doc["services"] if s["id"] == "sig")["mode"] == "sign-hybrid"


def test_ledger_failure_exits_3(env, capsys):
    p = env.fdir / "fleet-state.json"
    entries = json.loads(p.read_text())
    entries[0]["actor"] = "mallory/cli"
    p.write_text(json.dumps(entries))
    for cmd in (("plan",), ("status",), ("confirm", "sig", "accept-both"), ("verify",)):
        assert env.run(*cmd) == 3
    assert "ledger verification failed" in capsys.readouterr().err


def test_operator_command_without_tty_fails(env):
    before = (env.fdir / "fleet-state.json").read_bytes()
    r = subprocess.run([sys.executable, "-m", "aegis", "fleet", "confirm", "sig", "accept-both", *env.base],
                       stdin=subprocess.DEVNULL, capture_output=True, text=True, cwd=ROOT,
                       env={**os.environ, "AEGIS_HOME": str(env.home)})
    assert r.returncode == 4 and "interactive terminal" in r.stderr
    assert (env.fdir / "fleet-state.json").read_bytes() == before


def test_confirm_peer_keys_without_value_prints_expected_and_exits_2(env, capsys):
    capsys.readouterr()
    assert env.run("confirm", "ver", "accept-both", "--peer-keys") == 2
    assert "current expected value for ver:" in capsys.readouterr().out
    assert len(Ledger(str(env.fdir), load(str(env.man))).entries()) == 1


def test_init_never_overwrites_manifest_and_writes_starter(tmp_path, monkeypatch):
    monkeypatch.setenv("AEGIS_HOME", str(tmp_path / "home"))
    os.makedirs(tmp_path / "home")
    signing.keygen()
    monkeypatch.setattr(ok, "_prompt", lambda label: PASS)
    ok.keygen()
    man, fdir = tmp_path / "m.toml", tmp_path / "fd"
    base = ["--manifest", str(man), "--fleet-dir", str(fdir)]
    assert fc.main(["init", "--from-repos", "git@x:a/svc.git", "git@x:b/svc.git", "--name", "f", *base]) == 0
    fleet = load(str(man))
    assert sorted(fleet.services) == ["svc", "svc-2"]
    text = man.read_text()
    fdir2 = tmp_path / "fd2"
    assert fc.main(["init", "--from-repos", "git@x:other.git", "--manifest", str(man), "--fleet-dir", str(fdir2)]) == 0
    assert man.read_text() == text


def test_next_dry_run_and_forge_seam(env, monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(fc, "_forge", lambda: FakeForge(str(tmp_path / "forge")))
    capsys.readouterr()
    assert env.run("next") == 0
    out = capsys.readouterr().out
    assert "DRY RUN" in out and "estimated model calls: 0" in out
    assert len(Ledger(str(env.fdir), load(str(env.man))).entries()) == 1


def test_next_answers_must_be_a_directory(env, monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(fc, "_forge", lambda: FakeForge(str(tmp_path / "forge")))
    capsys.readouterr()
    assert env.run("next", "--execute", "--answers", str(tmp_path / "missing")) == 2
    assert "--answers: not a directory" in capsys.readouterr().err
    assert len(Ledger(str(env.fdir), load(str(env.man))).entries()) == 1


def test_dashboard_fleet_section_renders(env, capsys):
    env.run("confirm", "sig", "sign-hybrid")
    capsys.readouterr()
    env.run("status", "--json")
    fs = json.loads(capsys.readouterr().out)
    from aegis.cbom import build_cbom
    from aegis.planner import plan
    from aegis.scanner import scan_path
    sample = os.path.join(ROOT, "examples", "vuln-sample")
    inv = scan_path(sample)
    page = build_dashboard(inv, plan(inv)["steps"], build_cbom(inv, "d"), sample, "D", fleet_status=fs)
    assert "Fleet rollout - f" in page and "VIOLATION" in page and "sign-hybrid" in page
    assert "Fleet rollout" not in build_dashboard(inv, plan(inv)["steps"], build_cbom(inv, "d"), sample, "D")


def test_verify_trust_needs_a_genesis_operator(env, capsys):
    capsys.readouterr()
    assert env.run("verify") == 0
    assert "self-consistent only (no --trust)" in capsys.readouterr().out
    assert env.run("verify", "--trust", f"  {env.operator.upper()} ") == 0
    assert f"operator {env.operator} pinned" in capsys.readouterr().out
    later = "ab" * 32  # an operator added by a later trust update is not the root of trust
    _manifest(env.man, env.writer, env.operator)
    env.man.write_text(env.man.read_text().replace(f'operators = ["{env.operator}"]',
                                                   f'operators = ["{env.operator}", "{later}"]'))
    assert env.run("trust", "update") == 0
    assert env.run("verify") == 0
    capsys.readouterr()
    assert env.run("verify", "--trust", later) == 3
    assert "not an operator of this ledger's genesis entry" in capsys.readouterr().err
    assert env.run("verify", "--trust", env.operator) == 0


def test_repin_command_after_rebuild(env, capsys):
    (env.fdir / "fleet-state.json").unlink()
    assert env.run("plan") == 3
    assert "pinned genesis" in capsys.readouterr().err
    assert env.run("init") == 0
    assert "fleet repin" in capsys.readouterr().out
    assert env.run("plan") == 3
    assert env.run("repin") == 0
    assert "repinned" in capsys.readouterr().out
    assert env.run("plan") == 0


def test_ack_graph_command(env, capsys):
    env.man.write_text(env.man.read_text().replace('[[trust]]\nverifier = "ver"\nsigner = "sig"\n', ""))
    capsys.readouterr()
    assert env.run("status") == 0
    out = capsys.readouterr().out
    assert out.startswith("GRAPH CHANGED:") and "ack-graph" in out
    assert env.run("plan") == 0
    assert "manifest graph changed" in capsys.readouterr().out
    assert env.run("ack-graph") == 0
    assert "acknowledged (seq 1)" in capsys.readouterr().out
    assert env.run("plan") == 0
    assert "manifest graph changed" not in capsys.readouterr().out
    assert env.run("ack-graph") == 0
    assert "already acknowledged" in capsys.readouterr().out


def test_status_and_plan_list_blocked_config_prs_after_violations(env, monkeypatch, tmp_path, capsys):
    forge = FakeForge(str(tmp_path / "forge"))
    monkeypatch.setattr(fc, "_forge", lambda: forge)
    url = forge.create_pr("/nonexistent/sig.git", "aegis/sig/pqc-mode-hybrid-only", "main", "t", "b")
    led = Ledger(str(env.fdir), load(str(env.man)))
    led.append("pr_opened", {"service": "sig", "kind": "mode", "url": url, "mode": "hybrid-only",
                             "branch": "aegis/sig/pqc-mode-hybrid-only"}, "tester/cli")
    assert env.run("confirm", "sig", "sign-hybrid") == 0  # out of order: a violation, and hybrid-only blocked
    capsys.readouterr()
    assert env.run("status") == 0
    out = capsys.readouterr().out.splitlines()
    i = next(n for n, line in enumerate(out) if line.startswith("open PR "))
    assert out[0].startswith("VIOLATION") and all(line.startswith("VIOLATION") for line in out[:i])
    assert out[i].startswith(f"open PR {url} for sig hybrid-only — now blocked: ") and "mode=" in out[i + 1]
    assert env.run("plan") == 0
    out = capsys.readouterr().out.splitlines()
    i = next(n for n, line in enumerate(out) if line.startswith("open PR "))
    assert all(line.startswith("VIOLATION") for line in out[:i]) and not out[i + 1].startswith("VIOLATION")
    assert env.run("plan", "--json") == 0
    (p,) = json.loads(capsys.readouterr().out)["blocked_pull_requests"]
    assert p["url"] == url and p["mode"] == "hybrid-only" and p["blocked_by"]


def test_peer_keys_output_streams(env, tmp_path, capsys):
    capsys.readouterr()
    assert env.run("peer-keys", "ver") == 0
    r = capsys.readouterr()
    assert json.loads(r.out) == {} and r.err.startswith("peer_keys_sha3 ")
    out = tmp_path / "pk.json"
    assert env.run("peer-keys", "ver", "--out", str(out)) == 0
    r2 = capsys.readouterr()
    assert r2.out == "" and r2.err == r.err and json.loads(out.read_text()) == {}
    assert env.run("peer-keys", "sig") == 2
    r3 = capsys.readouterr()
    assert r3.out == "" and "is not a verifier" in r3.err


def test_verify_trust_needs_the_operator_to_have_signed_an_entry(env, tmp_path, monkeypatch, capsys):
    """A forged genesis that lists the real operator next to the forger's key, verified on a fresh AEGIS_HOME (no
    pin): self-consistent, but --trust with the real operator fails because that key signed nothing in it."""
    import hashlib
    from pqcrypto.sign import ml_dsa_65
    from aegis.attest import canonical_json
    from aegis.fleet import ledger as L
    pk2, sk2 = ml_dsa_65.keygen()
    ops = sorted([env.operator, keystore.fp(pk2)])
    data = {"fleet": "f", "writers": [env.writer], "operators": ops, "ledger_sha3": L.ledger_sha3_of([env.writer], ops)}
    e = {"seq": 0, "at_utc": keystore.now(), "actor": "mallory/cli", "kind": "genesis", "data": data,
         "prev_sha3": L.GENESIS_PREV, "signer_fp": keystore.fp(pk2), "public_key_b64": keystore.b64(pk2)}
    e["entry_sha3"] = hashlib.sha3_256(canonical_json(e)).hexdigest()
    e["signature_b64"] = keystore.b64(ml_dsa_65.sign(sk2, L.DOMAIN + e["entry_sha3"].encode()))
    forged = tmp_path / "forged"
    forged.mkdir()
    (forged / "fleet-state.json").write_text(json.dumps([e]))
    fresh = tmp_path / "fresh-home"
    fresh.mkdir()
    monkeypatch.setenv("AEGIS_HOME", str(fresh))
    base = ["--manifest", str(tmp_path / "none.toml"), "--fleet-dir", str(forged)]
    capsys.readouterr()
    assert fc.main(["verify", *base]) == 0
    assert "self-consistent only" in capsys.readouterr().out
    assert fc.main(["verify", "--trust", env.operator, *base]) == 3
    assert "has not signed any entry" in capsys.readouterr().err
    monkeypatch.setenv("AEGIS_HOME", str(env.home))
    assert env.run("verify", "--trust", env.operator) == 0  # the real ledger: its genesis is signed by that key
