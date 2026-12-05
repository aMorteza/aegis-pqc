"""Task 11: the fixture fleet, end to end and offline, through `aegis fleet` (aegis.fleet.cli.main).

Four repositories (tests/fixtures/fleet/make_fleet.py): a signer and two Python verifiers split from the staged_services
fixture, plus a Go manual node. The only seams are the operator prompt (operator_key._prompt), the forge
(fleet.cli._forge -> FakeForge), and the clock (fleet.cli._now for the planner, keystore.now for ledger timestamps).
Code pull requests come from answer books (`next --answers`), so no model or network is reached.
"""
import datetime
import hashlib
import importlib.util
import json
import os
import subprocess
import time

import pytest

from aegis import keystore, signing
from aegis.fleet import cli as fc
from aegis.fleet import operator_key as ok
from aegis.fleet.forge import FakeForge
from aegis.fleet.ledger import Ledger
from aegis.fleet.manifest import load
from aegis.fleet.state import epoch
from aegis.inference.adapters.answer_book import pending

PASS = "correct horse battery"
_spec = importlib.util.spec_from_file_location(
    "make_fleet", os.path.join(os.path.dirname(__file__), "fixtures", "fleet", "make_fleet.py"))
mf = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mf)

SIGNER = "token-issuer"
PY = ("ledger-api", "orders-api", "token-issuer")
VERIFIERS = mf.VERIFIERS
SANDBOX = ["--sandbox", "none", "--allow-unsandboxed", "--no-resolve-deps"]


@pytest.fixture(autouse=True)
def gitenv(tmp_path, monkeypatch):
    cfg = tmp_path / "gitconfig"
    cfg.write_text("")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(cfg))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    for who in ("AUTHOR", "COMMITTER"):
        monkeypatch.setenv(f"GIT_{who}_NAME", "Fleet Test")
        monkeypatch.setenv(f"GIT_{who}_EMAIL", "fleet@example.com")


class Clock:
    """Frozen until moved: one time source for the planner (`now`) and the ledger's at_utc (`iso`)."""

    def __init__(self):
        self.t = float(int(time.time()))

    def now(self):
        return self.t

    def iso(self):
        return datetime.datetime.fromtimestamp(self.t, datetime.UTC).isoformat()


class Env:
    def __init__(self, tmp_path, monkeypatch, capsys):
        home = tmp_path / "home"
        home.mkdir()
        monkeypatch.setenv("AEGIS_HOME", str(home))
        self.writer = signing.keygen()
        monkeypatch.setattr(ok, "_prompt", lambda label: PASS)
        self.operator = ok.keygen()
        self.repos = mf.build_repos(str(tmp_path / "repos"))
        self.man = tmp_path / "aegis-fleet.toml"
        mf.write_manifest(str(self.man), self.repos, self.writer, self.operator)
        self.fdir = tmp_path / "fleet"
        self.forge = FakeForge(str(tmp_path / "forge"))
        monkeypatch.setattr(fc, "_forge", lambda: self.forge)
        self.clock = Clock()
        monkeypatch.setattr(fc, "_now", self.clock.now)
        monkeypatch.setattr(keystore, "now", self.clock.iso)
        self.capsys = capsys
        self.base = ["--manifest", str(self.man), "--fleet-dir", str(self.fdir)]

    def cli(self, *argv):
        """Run `aegis fleet <argv>`; returns (exit code, stdout, stderr)."""
        self.capsys.readouterr()
        rc = fc.main([*argv, *self.base])
        out = self.capsys.readouterr()
        return rc, out.out, out.err

    def ok(self, *argv):
        rc, out, err = self.cli(*argv)
        assert rc == 0, (argv, rc, out, err)
        return out, err

    def plan(self):
        out, _ = self.ok("plan", "--json")
        return {(a["service"], a["kind"], a["target_mode"]): a["blocked_by"] for a in json.loads(out)["actions"]}

    def entries(self):
        return Ledger(str(self.fdir), load(str(self.man))).entries()

    def prs(self):
        p = os.path.join(self.forge.root, "prs.json")
        return json.load(open(p)) if os.path.exists(p) else []

    def opened(self):
        return [e["data"] for e in self.entries() if e["kind"] == "pr_opened"]


@pytest.fixture
def env(tmp_path, monkeypatch, capsys):
    return Env(tmp_path, monkeypatch, capsys)


def _show(repo, ref, rel):
    return subprocess.run(["git", "show", f"{ref}:{rel}"], cwd=repo, check=True, capture_output=True).stdout


def _confirmed(out):
    assert "confirmed at" in out and "OUT OF ORDER" not in out, out


def test_fleet_end_to_end(env, tmp_path):
    answers = mf.write_answer_books(str(tmp_path / "answers"))
    nxt = ["next", "--execute", "--answers", answers, "--answers-model", "reference", *SANDBOX]

    # 1. init, discover: the undeclared second verifier is suggested and blocks the signer's sign-hybrid until accepted
    out, _ = env.ok("init")
    assert "genesis written" in out
    out, _ = env.ok("discover")
    assert "suggested: ledger-api verifies token-issuer" in out and "1 suggestion(s), 1 recorded" in out
    assert "open suggested edge ledger-api" in env.plan()[(SIGNER, "mode", "sign-hybrid")]
    env.ok("edge", "accept", "ledger-api", SIGNER)
    assert not any("suggested" in r for r in env.plan()[(SIGNER, "mode", "sign-hybrid")])
    env.ok("discover")  # the accepted edge is not suggested again
    assert [e["kind"] for e in env.entries()].count("edge_suggested") == 1

    # 2. next --execute: one code pull request per Python service, none for the Go node; a rerun opens nothing
    out, _ = env.ok(*nxt)
    assert "audit-go: mode -> accept-both" in out and "checklist" in out
    prs = env.prs()
    assert sorted(p["branch"] for p in prs) == [f"aegis/{s}/pqc-staged" for s in PY]
    assert sorted(d["service"] for d in env.opened() if d["kind"] == "code") == list(PY)
    assert not any(p["repo"] == env.repos["audit-go"] for p in prs)
    assert "hold" not in [e["kind"] for e in env.entries()] and pending(answers) == []
    for p in prs:
        assert p["body"].count("## Rollout") == 1, p["branch"]
    env.ok(*nxt)
    assert len(env.prs()) == 3 and len(env.opened()) == 3

    # 3. merge them; refresh (status); confirm accept-both everywhere (the Go node manually)
    env.clock.t += 600
    for p in prs:
        mf.merge(env.forge, p["url"])
    env.ok("status")
    assert [e["kind"] for e in env.entries()].count("pr_merged") == 3
    for sid in PY:
        _confirmed(env.ok("confirm", sid, "accept-both")[0])
    _confirmed(env.ok("confirm", "audit-go", "accept-both", "--manual")[0])
    sh = env.plan()[(SIGNER, "mode", "sign-hybrid")]
    assert "key not collected" in sh and "verifier orders-api peer keys not confirmed" in sh

    # 4. key add -> peer-key pull requests (file output for the Go node) -> merge -> confirm --peer-keys per verifier
    from pqcrypto.sign import ml_dsa_65
    pk, _ = ml_dsa_65.keygen()
    (tmp_path / "issuer.mldsa").write_bytes(pk)
    env.ok("key", "add", SIGNER, str(tmp_path / "issuer.mldsa"))
    out, _ = env.ok(*nxt)
    peer_prs = [p for p in env.prs() if p["branch"].endswith("/pqc-peer-keys")]
    assert sorted(p["branch"] for p in peer_prs) == ["aegis/ledger-api/pqc-peer-keys", "aegis/orders-api/pqc-peer-keys"]
    assert len(env.prs()) == 5  # no mode pull request yet: sign-hybrid is still blocked
    env.clock.t += 600
    for p in peer_prs:
        mf.merge(env.forge, p["url"])
    env.ok("status")
    expected = json.dumps({mf.SIGNER_ED25519: pk.hex()}, sort_keys=True, separators=(",", ":")).encode()
    for v in VERIFIERS:
        _, err = env.ok("peer-keys", v)
        sha = err.split("peer_keys_sha3 ")[1].split()[0]
        assert sha == hashlib.sha3_256(expected).hexdigest()
        deployed = (_show(env.repos[v], "main", "deploy/peer-keys.json") if v != "audit-go" else
                    (env.fdir / "work" / "peer-keys" / "audit-go.json").read_bytes())
        assert deployed == expected, v
        _confirmed(env.ok("confirm", v, "accept-both", "--peer-keys", sha, *(["--manual"] if v == "audit-go" else []))[0])

    # 5. sign-hybrid is allowed -> config pull request -> merge -> confirm
    assert env.plan()[(SIGNER, "mode", "sign-hybrid")] == []
    env.ok(*nxt)
    (mode_pr,) = [p for p in env.prs() if p["branch"] == f"aegis/{SIGNER}/pqc-mode-sign-hybrid"]
    assert len(env.prs()) == 6
    env.clock.t += 600
    mf.merge(env.forge, mode_pr["url"])
    assert _show(env.repos[SIGNER], "main", "deploy/values.yaml") == b'env:\n  AEGIS_PQC_SIGNATURE_MODE: "sign-hybrid"\n'
    env.ok("status")
    _confirmed(env.ok("confirm", SIGNER, "sign-hybrid")[0])
    out, _ = env.ok(*nxt)
    # the only step now open is the signer's own hybrid-only (it verifies nothing); every verifier waits
    assert [p["branch"] for p in env.prs()[6:]] == [f"aegis/{SIGNER}/pqc-mode-hybrid-only"]
    for v in VERIFIERS:
        (row,) = [line for line in out.splitlines() if line.startswith(f"{v}: mode -> hybrid-only")]
        assert f"signature lifetime of {SIGNER} not elapsed" in row, row

    # 6. hybrid-only for the verifiers waits for the signer's max_signature_lifetime (1h) after its sign-hybrid
    (sh_entry,) = [e for e in env.entries() if e["kind"] == "mode_confirmed" and e["data"]["mode"] == "sign-hybrid"]
    signed_at = epoch(sh_entry["at_utc"])
    env.clock.t = signed_at + 3599
    plan = env.plan()
    for v in VERIFIERS:
        assert plan[(v, "mode", "hybrid-only")] == [f"signature lifetime of {SIGNER} not elapsed"], v
    assert plan[(SIGNER, "mode", "hybrid-only")] == []  # self_verifies = false: it verifies nothing
    env.clock.t = signed_at + 3600
    plan = env.plan()
    for v in VERIFIERS:
        assert plan[(v, "mode", "hybrid-only")] == [], v
    _confirmed(env.ok("confirm", "orders-api", "hybrid-only")[0])
    out, _ = env.ok("status")
    assert "VIOLATION" not in out and "orders-api: mode=hybrid-only" in out
    assert not any(e["data"].get("out_of_order") for e in env.entries() if e["kind"] == "mode_confirmed")

    # 7. verify --trust passes; changing any ledger byte (not just whitespace) fails it
    out, _ = env.ok("verify", "--trust", env.operator)
    assert out.startswith("ledger ok:")
    assert env.cli("verify", "--trust", env.writer)[0] == 3
    path = env.fdir / "fleet-state.json"
    raw = path.read_bytes()
    spots = [i for i in range(len(raw)) if raw[i] not in b" \t\r\n"]
    sample = spots[::max(1, len(spots) // 100)] + [spots[-1]]
    for i in sample:
        path.write_bytes(raw[:i] + (b"0" if raw[i] != ord("0") else b"1") + raw[i + 1:])
        rc, _, err = env.cli("verify", "--trust", env.operator)
        assert rc == 3 and "ledger verification failed" in err, (i, raw[max(0, i - 20):i + 20])
    path.write_bytes(raw)
    assert env.cli("verify", "--trust", env.operator)[0] == 0


def test_out_of_order_confirm_blocks_dependants(env):
    """A sign-hybrid the plan does not allow is recorded (out_of_order), shows as a violation, and blocks the hybrid-only
    of every verifier of that signer even once its signature lifetime has passed; downgrading clears it."""
    env.ok("init")
    _confirmed(env.ok("confirm", "audit-go", "accept-both", "--manual")[0])
    out, _ = env.ok("confirm", SIGNER, "sign-hybrid")
    assert "OUT OF ORDER" in out
    e = env.entries()[-1]
    assert e["kind"] == "mode_confirmed" and e["data"]["out_of_order"] is True
    env.clock.t += 3600 + 1  # the lifetime has passed: only the violation can block now
    out, _ = env.ok("status")
    assert out.startswith("VIOLATION")
    assert f"VIOLATION {SIGNER}: key not collected while {SIGNER} signs hybrid" in out
    assert f"VIOLATION {SIGNER}: verifier orders-api below accept-both while {SIGNER} signs hybrid" in out
    plan = env.plan()
    assert plan[("audit-go", "mode", "hybrid-only")] == [f"violation at {SIGNER}"]
    assert f"violation at {SIGNER}" in plan[("orders-api", "mode", "hybrid-only")]
    assert plan[("ledger-api", "mode", "hybrid-only")] == ["ledger-api below accept-both"]  # no edge: not a dependant
    assert f"violation at {SIGNER}" in plan[(SIGNER, "mode", "hybrid-only")]
    before = len(env.entries())
    rc, out, _ = env.cli("next", "--execute", *SANDBOX, "--max-repos", "0")
    (row,) = [line for line in out.splitlines() if line.startswith("audit-go: mode -> hybrid-only")]
    assert rc == 0 and f"violation at {SIGNER}" in row and len(env.prs()) == 0
    assert len(env.entries()) == before  # nothing recorded: the code actions were deferred, the rest blocked

    out, _ = env.ok("confirm", SIGNER, "accept-both")  # the operator resolves it by downgrading
    assert "OUT OF ORDER" in out  # a downgrade is always recorded as out of order
    out, _ = env.ok("status")
    assert "VIOLATION" not in out
    assert env.plan()[("audit-go", "mode", "hybrid-only")] == [f"signer {SIGNER} not at sign-hybrid"]
