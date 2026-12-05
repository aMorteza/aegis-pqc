"""Task 8: the fleet executor (fleet next, refresh, confirm, override, edge decisions)."""
import hashlib
import json
import os
import shutil
import subprocess
import time

import pytest
from _fleet_helpers import ACTOR, make_env

from aegis.fleet import executor as ex
from aegis.fleet import keys, planner
from aegis.fleet.forge import FakeForge
from aegis.fleet.manifest import Service, Trust, graph_sha3
from aegis.fleet.planner import Action
from aegis.fleet.state import state_from_ledger
from aegis.inference.adapters import RecordedPort
from aegis.sandbox import SandboxRunner

FIX = os.path.join(os.path.dirname(__file__), "fixtures", "remediation", "staged_services", "before")
ED, ED2 = "a" * 64, "b" * 64
PER_ITEM = 4 + 3 + 1  # Budgets defaults: patch attempts + test attempts + one describe
OPTS = {"sandbox": SandboxRunner(backend="none"), "orchestrator_options": {"allow_unsandboxed": True}}


def _git(*a, cwd):
    return subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True, text=True).stdout


@pytest.fixture(autouse=True)
def gitenv(tmp_path, monkeypatch):
    cfg = tmp_path / "gitconfig"
    cfg.write_text("")
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(cfg))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    for who in ("AUTHOR", "COMMITTER"):
        monkeypatch.setenv(f"GIT_{who}_NAME", "Fleet Test")
        monkeypatch.setenv(f"GIT_{who}_EMAIL", "fleet@example.com")


def _origin(tmp_path, name, src=FIX, extra=None, prefix=""):
    bare = tmp_path / f"{name}.git"
    _git("init", "--bare", "-b", "main", str(bare), cwd=tmp_path)
    seed = tmp_path / f"seed-{name}"
    if src:
        shutil.copytree(src, seed / prefix if prefix else seed, ignore=shutil.ignore_patterns("__pycache__"))
    else:
        seed.mkdir()
        (seed / "README").write_text("x\n")
    for rel, text in (extra or {}).items():
        (seed / rel).parent.mkdir(parents=True, exist_ok=True)
        (seed / rel).write_text(text)
    _git("init", "-b", "main", cwd=seed)
    _git("add", "-A", cwd=seed)
    _git("commit", "-m", "init", cwd=seed)
    _git("push", str(bare), "main", cwd=seed)
    return str(bare)


def _svc(sid, repo, roles=("signer", "verifier"), language="Python", mode_config=None, peer_keys_config=None,
         keys_=(ED,), path=".", self_verifies=None):
    signer = "signer" in roles
    return Service(id=sid, repo=repo, path=path, language=language, roles=frozenset(roles),
                   signer_ed25519_public_keys=tuple(keys_) if signer else (),
                   max_signature_lifetime_s=3600 if signer else 0, external_verifiers="none",
                   self_verifies=signer if self_verifies is None else self_verifies,
                   mode_config=mode_config, peer_keys_config=peer_keys_config)


class _Ports:
    """Port factory: a fresh port per code action (a RecordedPort consumes its script); counts the calls."""

    def __init__(self, script_fn):
        self.script_fn, self.services = script_fn, []

    def __call__(self, service):
        self.services.append(service)
        return RecordedPort(self.script_fn())


def _reference():
    from _qualify_helpers import reference_script
    return _Ports(lambda: reference_script("staged_services"))


def _refusing():
    return _Ports(lambda: [{"__stop__": "refusal", "detail": "no"}] * 40)


def _never(_service):
    raise AssertionError("no model port may be built")


def _run(fleet, ledger, forge, actions, tmp_path, port, **kw):
    kw.setdefault("dry_run", False)
    return ex.execute(fleet, ledger, forge, actions, port=port, workdir=str(tmp_path / "work"), actor=ACTOR,
                      **OPTS, **kw)


def _code(sid):
    return Action(sid, "code", None, ())


def _branches(bare):
    return _git("branch", "--list", "aegis/*", cwd=bare).split()


def _prs(forge):
    p = os.path.join(forge.root, "prs.json")
    return json.load(open(p)) if os.path.exists(p) else []


def _kinds(ledger):
    return [e["kind"] for e in ledger.entries()]


def test_dry_run_writes_nothing(tmp_path, monkeypatch):
    repo = _origin(tmp_path, "svc")
    fleet, ledger = make_env(tmp_path, monkeypatch, {"svc": _svc("svc", repo)})
    forge = FakeForge(str(tmp_path / "forge"))
    actions = ex.next_actions(fleet, ledger, time.time())
    assert [a for a in actions if a.allowed] == [_code("svc")]
    before = ledger.entries()
    (res,) = _run(fleet, ledger, forge, [_code("svc")], tmp_path, _never, dry_run=True)
    assert res["dry_run"] and res["repo"] == repo and res["branch"] == "aegis/svc/pqc-staged"
    assert res["eligible_items"] == 2 and res["estimated_model_calls"] == 2 * PER_ITEM
    assert ledger.entries() == before and _prs(forge) == [] and _branches(repo) == []


def test_code_action_opens_pr_and_records(tmp_path, monkeypatch):
    """Monorepo layout: the service lives under apps/svc; every pushed path carries that prefix."""
    repo = _origin(tmp_path, "svc", prefix="apps/svc", extra={"README": "monorepo\n"})
    fleet, ledger = make_env(tmp_path, monkeypatch, {"svc": _svc("svc", repo, path="apps/svc")})
    forge = FakeForge(str(tmp_path / "forge"))
    ports = _reference()
    (res,) = _run(fleet, ledger, forge, [_code("svc")], tmp_path, ports)
    assert ports.services == ["svc"]
    br = "aegis/svc/pqc-staged"
    head = _git("rev-parse", br, cwd=repo).strip()
    assert res["pr"] == "fake://" + repo + "/pull/1" and res["head_sha"] == head and len(res["shipped"]) == 2
    entry = ledger.entries()[-1]
    assert entry["kind"] == "pr_opened" and entry["actor"] == ACTOR
    assert entry["data"] == {"service": "svc", "kind": "code", "url": res["pr"], "branch": br, "head_sha": head}
    wis = sorted(res["shipped"])
    pushed = sorted(_git("diff", "--name-only", "main", br, cwd=repo).split())
    assert pushed == sorted("apps/svc/" + p for p in [f".aegis/attestations/{w}.json" for w in wis] + [
        "signer/aegis_pqc_rollout.py", "signer/service.py", "tests/test_pqc_signer.py",
        "tests/test_pqc_verifier.py", "verifier/aegis_pqc_rollout.py", "verifier/service.py"])
    (pr,) = _prs(forge)
    assert pr["base"] == "main" and pr["branch"] == br and pr["body"].count("## Rollout") == 2
    st = state_from_ledger(ledger.entries(), fleet)
    assert st.code_pr == {"svc": "open"}
    assert not any(a.kind == "code" for a in ex.next_actions(fleet, ledger, time.time()))


def test_idempotent_after_crash(tmp_path, monkeypatch):
    repo = _origin(tmp_path, "svc")
    fleet, ledger = make_env(tmp_path, monkeypatch, {"svc": _svc("svc", repo)})
    forge = FakeForge(str(tmp_path / "forge"))
    real = ledger.append

    class Crash(Exception):
        pass

    def crash(kind, data, actor):
        if kind == "pr_opened":
            raise Crash()
        return real(kind, data, actor)
    monkeypatch.setattr(ledger, "append", crash)
    with pytest.raises(Crash):
        _run(fleet, ledger, forge, [_code("svc")], tmp_path, _reference())
    monkeypatch.setattr(ledger, "append", real)
    assert len(_prs(forge)) == 1 and "pr_opened" not in _kinds(ledger)
    assert _code("svc") in ex.next_actions(fleet, ledger, time.time())
    (res,) = _run(fleet, ledger, forge, [_code("svc")], tmp_path, _never)  # adopts the PR: no model calls
    (pr,) = _prs(forge)
    assert res["pr"] == pr["url"] and res["existing"]
    entry = ledger.entries()[-1]
    assert entry["data"] == {"service": "svc", "kind": "code", "url": pr["url"], "branch": "aegis/svc/pqc-staged",
                             "head_sha": _git("rev-parse", "aegis/svc/pqc-staged", cwd=repo).strip()}
    assert _kinds(ledger).count("pr_opened") == 1


def test_repush_after_branch_moved_is_a_conflict(tmp_path, monkeypatch):
    """A closed code PR is retried; the lease is the recorded head_sha, so a foreign commit on the branch is never
    overwritten: the result is a conflict and nothing is recorded."""
    repo = _origin(tmp_path, "svc")
    fleet, ledger = make_env(tmp_path, monkeypatch, {"svc": _svc("svc", repo)})
    forge = FakeForge(str(tmp_path / "forge"))
    (res,) = _run(fleet, ledger, forge, [_code("svc")], tmp_path, _reference())
    prs = _prs(forge)
    prs[0]["state"] = "closed"
    with open(os.path.join(forge.root, "prs.json"), "w") as f:
        json.dump(prs, f)
    assert ex.refresh(ledger, fleet, forge) == [{"url": res["pr"], "state": "closed"}]
    other = tmp_path / "other"
    _git("clone", "-b", "aegis/svc/pqc-staged", repo, str(other), cwd=tmp_path)
    (other / "foreign.txt").write_text("someone else\n")
    _git("add", "foreign.txt", cwd=other)
    _git("commit", "-m", "foreign", cwd=other)
    _git("push", "origin", "aegis/svc/pqc-staged", cwd=other)
    foreign = _git("rev-parse", "HEAD", cwd=other).strip()
    n = len(ledger.entries())
    assert _code("svc") in ex.next_actions(fleet, ledger, time.time())
    (res2,) = _run(fleet, ledger, forge, [_code("svc")], tmp_path, _never)  # refused before any model call
    assert "conflict" in res2 and "pr" not in res2
    assert len(ledger.entries()) == n and len(_prs(forge)) == 1
    assert _git("rev-parse", "aegis/svc/pqc-staged", cwd=repo).strip() == foreign


def test_hold_recorded_and_nothing_pushed(tmp_path, monkeypatch):
    repo = _origin(tmp_path, "svc")
    fleet, ledger = make_env(tmp_path, monkeypatch, {"svc": _svc("svc", repo)})
    forge = FakeForge(str(tmp_path / "forge"))
    ports = _refusing()
    (res,) = _run(fleet, ledger, forge, [_code("svc")], tmp_path, ports)
    main = _git("rev-parse", "main", cwd=repo).strip()
    entry = ledger.entries()[-1]
    assert entry["kind"] == "hold" and set(entry["data"]) == {"service", "reasons", "head"}
    assert entry["data"]["service"] == "svc" and entry["data"]["head"] == main
    assert res["hold"] == entry["data"]["reasons"] and len(res["hold"]) == 2
    assert all("HOLD" in r for r in res["hold"])
    assert _branches(repo) == [] and _prs(forge) == []
    # a held service's code action is the retry: skipped while the repository is unchanged
    assert _code("svc") in ex.next_actions(fleet, ledger, time.time())
    (res,) = _run(fleet, ledger, forge, [_code("svc")], tmp_path, ports)
    assert res["skipped"] == "repo unchanged since hold" and ports.services == ["svc"]
    seed = tmp_path / "seed-svc"
    (seed / "NEWS").write_text("changed\n")
    _git("add", "NEWS", cwd=seed)
    _git("commit", "-m", "change", cwd=seed)
    _git("push", repo, "main", cwd=seed)
    (res,) = _run(fleet, ledger, forge, [_code("svc")], tmp_path, ports)
    assert "hold" in res and ports.services == ["svc", "svc"]
    assert ledger.entries()[-1]["data"]["head"] == _git("rev-parse", "main", cwd=repo).strip() != main


def _partial():
    """The first planned item gets the reference answers (SHIP); the other is refused (HOLD)."""
    from _qualify_helpers import reference_script
    return _Ports(lambda: reference_script("staged_services")[:3] + [{"__stop__": "refusal", "detail": "no"}] * 20)


def test_signer_only_partial_ship_pushes_and_reports_held(tmp_path, monkeypatch):
    repo = _origin(tmp_path, "svc")
    fleet, ledger = make_env(tmp_path, monkeypatch, {"svc": _svc("svc", repo, roles=("signer",), self_verifies=False)})
    forge = FakeForge(str(tmp_path / "forge"))
    (res,) = _run(fleet, ledger, forge, [_code("svc")], tmp_path, _partial())
    assert len(res["shipped"]) == 1 and len(res["held_items"]) == 1 and "HOLD" in res["held_items"][0]
    (pr,) = _prs(forge)
    assert res["held_items"][0] in pr["body"] and _branches(repo) == ["aegis/svc/pqc-staged"]
    assert "hold" not in _kinds(ledger) and _kinds(ledger)[-1] == "pr_opened"
    pushed = _git("diff", "--name-only", "main", "aegis/svc/pqc-staged", cwd=repo).split()
    assert f".aegis/attestations/{res['shipped'][0]}.json" in pushed
    assert not any(p.endswith(f"{res['held_items'][0].split()[0]}.json") for p in pushed)


@pytest.mark.parametrize("roles", [("signer", "verifier"), ("signer",)])  # a self-verifying signer verifies itself
def test_verifier_partial_ship_holds_and_pushes_nothing(tmp_path, monkeypatch, roles):
    repo = _origin(tmp_path, "svc")
    fleet, ledger = make_env(tmp_path, monkeypatch, {"svc": _svc("svc", repo, roles=roles)})
    forge = FakeForge(str(tmp_path / "forge"))
    (res,) = _run(fleet, ledger, forge, [_code("svc")], tmp_path, _partial())
    entry = ledger.entries()[-1]
    assert entry["kind"] == "hold" and res["hold"] == entry["data"]["reasons"] and len(res["hold"]) == 1
    assert _branches(repo) == [] and _prs(forge) == []


def test_monorepo_services_get_own_clones_and_branches(tmp_path, monkeypatch):
    values = "env:\n  AEGIS_PQC_SIGNATURE_MODE: classical\n"
    repo = _origin(tmp_path, "mono", src=None, extra={"a/values.yaml": values, "b/values.yaml": values})
    services = {s: _svc(s, repo, path=s, mode_config={"file": f"{s}/values.yaml", "key": "env.AEGIS_PQC_SIGNATURE_MODE"})
                for s in ("a", "b")}
    fleet, ledger = make_env(tmp_path, monkeypatch, services)
    forge = FakeForge(str(tmp_path / "forge"))
    res = _run(fleet, ledger, forge, [Action(s, "mode", "accept-both", ()) for s in ("a", "b")], tmp_path, _never)
    assert [r["branch"] for r in res] == ["aegis/a/pqc-mode-accept-both", "aegis/b/pqc-mode-accept-both"]
    assert sorted(_branches(repo)) == ["aegis/a/pqc-mode-accept-both", "aegis/b/pqc-mode-accept-both"]
    for s in ("a", "b"):
        assert _git("diff", "--name-only", "main", f"aegis/{s}/pqc-mode-accept-both", cwd=repo).split() == [
            f"{s}/values.yaml"]
        assert (tmp_path / "work" / s / ".git").is_dir()
    assert len(_prs(forge)) == 2 and _kinds(ledger).count("pr_opened") == 2


def test_mode_config_pr_and_checklist_fallback(tmp_path, monkeypatch):
    values = "env:\n  AEGIS_PQC_SIGNATURE_MODE: classical\n"
    r1 = _origin(tmp_path, "cfg", src=None, extra={"deploy/values.yaml": values})
    r2 = _origin(tmp_path, "nocfg", src=None)
    r3 = _origin(tmp_path, "badkey", src=None, extra={"deploy/values.yaml": values})
    mc = {"file": "deploy/values.yaml", "key": "env.AEGIS_PQC_SIGNATURE_MODE"}
    services = {"cfg": _svc("cfg", r1, mode_config=mc), "nocfg": _svc("nocfg", r2),
                "badkey": _svc("badkey", r3, mode_config={"file": "deploy/values.yaml", "key": "env.MISSING"})}
    fleet, ledger = make_env(tmp_path, monkeypatch, services)
    forge = FakeForge(str(tmp_path / "forge"))
    acts = [Action(s, "mode", "accept-both", ()) for s in ("cfg", "nocfg", "badkey")]
    dry = _run(fleet, ledger, forge, acts, tmp_path, _never, dry_run=True)
    assert [r.get("would") for r in dry] == ["pr", "checklist", "checklist"] and _prs(forge) == []
    assert _branches(r1) == [] and not _git("status", "--porcelain", cwd=tmp_path / "work" / "cfg").strip()
    res = _run(fleet, ledger, forge, acts, tmp_path, _never)
    br = "aegis/cfg/pqc-mode-accept-both"
    assert res[0]["pr"] and res[0]["branch"] == br
    assert _git("show", f"{br}:deploy/values.yaml", cwd=r1) == values.replace("classical", "\"accept-both\"")
    assert _git("diff", "--name-only", "main", br, cwd=r1).split() == ["deploy/values.yaml"]
    entry = ledger.entries()[-1]
    assert entry["data"] == {"service": "cfg", "kind": "mode", "url": res[0]["pr"], "branch": br,
                             "mode": "accept-both", "head_sha": _git("rev-parse", br, cwd=r1).strip()}
    assert "AEGIS_PQC_SIGNATURE_MODE=accept-both" in res[1]["checklist"] and "fleet confirm nocfg" in res[1]["checklist"]
    assert "checklist" in res[2] and "env.MISSING" in res[2]["checklist"]
    assert _branches(r2) == [] and _branches(r3) == [] and len(_prs(forge)) == 1
    assert ex.MERGE_CHECK in _prs(forge)[0]["body"]
    # idempotent: the same open PR is neither duplicated nor re-recorded
    n = len(ledger.entries())
    again = _run(fleet, ledger, forge, acts[:1], tmp_path, _never)
    assert again[0]["pr"] == res[0]["pr"] and len(_prs(forge)) == 1 and len(ledger.entries()) == n


def test_dry_run_with_missing_mode_config_file_is_a_checklist(tmp_path, monkeypatch):
    repo = _origin(tmp_path, "cfg", src=None)  # mode_config names a file the repository does not have
    services = {"cfg": _svc("cfg", repo, mode_config={"file": "deploy/values.yaml", "key": "env.MODE"})}
    fleet, ledger = make_env(tmp_path, monkeypatch, services)
    (res,) = _run(fleet, ledger, FakeForge(str(tmp_path / "forge")), [Action("cfg", "mode", "accept-both", ())],
                  tmp_path, _never, dry_run=True)
    assert res.get("would") == "checklist" and "error" not in res


def test_peer_keys_pr_written_and_hash_recorded(tmp_path, monkeypatch):
    rv = _origin(tmp_path, "ver", src=None)
    services = {"sig": _svc("sig", "unused-sig"), "sig2": _svc("sig2", "unused-sig2", keys_=(ED2,)),
                "ver": _svc("ver", rv, roles=("verifier",), peer_keys_config={"file": "deploy/peer-keys.json"}),
                "ver2": _svc("ver2", "unused-ver2", roles=("verifier",))}
    trust = [Trust("ver", "sig"), Trust("ver", "sig2"), Trust("ver2", "sig")]
    fleet, ledger = make_env(tmp_path, monkeypatch, services, trust)
    forge = FakeForge(str(tmp_path / "forge"))
    keys.add_key(ledger, fleet, "sig", b"\x01" * 1952, None, ACTOR)
    allowed = [a for a in ex.next_actions(fleet, ledger, time.time()) if a.allowed and a.kind == "peer_keys"]
    acts = [a for a in allowed if a.service in ("ver", "ver2")]
    assert [a.service for a in acts] == ["ver", "ver2"]
    res = _run(fleet, ledger, forge, acts, tmp_path, _never)
    st = state_from_ledger(ledger.entries(), fleet)
    want = planner.peer_keys_sha3(fleet, st, "ver")
    br = "aegis/ver/pqc-peer-keys"
    assert res[0]["peer_keys_sha3"] == want and res[0]["branch"] == br and want in _prs(forge)[0]["body"]
    assert ex.MERGE_CHECK in _prs(forge)[0]["body"]
    data = _git("show", f"{br}:deploy/peer-keys.json", cwd=rv).encode()
    assert hashlib.sha3_256(data).hexdigest() == want and json.loads(data) == {ED: "01" * 1952}
    entry = ledger.entries()[-1]
    assert entry["data"] == {"service": "ver", "kind": "peer_keys", "url": res[0]["pr"], "branch": br,
                             "head_sha": _git("rev-parse", br, cwd=rv).strip()}
    out = tmp_path / "work" / "peer-keys" / "ver2.json"
    assert res[1]["written"] == str(out) and "pr" not in res[1]
    assert res[1]["peer_keys_sha3"] == planner.peer_keys_sha3(fleet, st, "ver2")
    assert hashlib.sha3_256(out.read_bytes()).hexdigest() == res[1]["peer_keys_sha3"]
    # a newly collected key changes the file: the open PR's branch is updated under the recorded lease
    keys.add_key(ledger, fleet, "sig2", b"\x02" * 1952, None, ACTOR)
    (again,) = _run(fleet, ledger, forge, [Action("ver", "peer_keys", None, ())], tmp_path, _never)
    assert again["pr"] == res[0]["pr"] and len(_prs(forge)) == 1
    assert json.loads(_git("show", f"{br}:deploy/peer-keys.json", cwd=rv)) == {ED: "01" * 1952, ED2: "02" * 1952}
    entry = ledger.entries()[-1]
    assert entry["kind"] == "pr_opened" and entry["data"]["head_sha"] == _git("rev-parse", br, cwd=rv).strip()


def test_max_repos_cap(tmp_path, monkeypatch):
    r1, r2 = _origin(tmp_path, "one"), _origin(tmp_path, "two")
    fleet, ledger = make_env(tmp_path, monkeypatch, {"one": _svc("one", r1), "two": _svc("two", r2)})
    forge = FakeForge(str(tmp_path / "forge"))
    acts = [_code("one"), _code("two")]
    dry = _run(fleet, ledger, forge, acts, tmp_path, _never, dry_run=True, max_repos=1)
    assert dry[0]["estimated_model_calls"] == 2 * PER_ITEM and "estimated_model_calls" not in dry[1]
    assert "max_repos" in dry[1]["deferred"]
    ports = _refusing()
    res = _run(fleet, ledger, forge, acts, tmp_path, ports, max_repos=1)
    assert "hold" in res[0] and "max_repos" in res[1]["deferred"] and ports.services == ["one"]
    assert _kinds(ledger).count("hold") == 1


def test_blocked_and_violation_actions_are_not_executed(tmp_path, monkeypatch):
    fleet, ledger = make_env(tmp_path, monkeypatch, {"svc": _svc("svc", "unused")})
    forge = FakeForge(str(tmp_path / "forge"))
    res = _run(fleet, ledger, forge, [Action("svc", "mode", "accept-both", ("code pull request not merged",)),
                                       Action("svc", "violation", "classical", ("I1",))], tmp_path, _never)
    assert res[0]["blocked"] == ["code pull request not merged"] and res[1]["violation"] == ["I1"]
    assert _kinds(ledger) == ["genesis"]


def test_confirm_out_of_order_flagged(tmp_path, monkeypatch):
    services = {"svc": _svc("svc", "unused"), "gosvc": _svc("gosvc", "unused-go", roles=("verifier",), language="Go")}
    fleet, ledger = make_env(tmp_path, monkeypatch, services)
    now = time.time()
    e = ex.confirm(ledger, fleet, "svc", "accept-both", manual=False, peer_keys_sha3=None, now=now, actor=ACTOR)
    assert e["kind"] == "mode_confirmed" and e["data"] == {
        "service": "svc", "mode": "accept-both", "manual": False, "peer_keys_sha3": None, "out_of_order": True,
        "graph_sha3": graph_sha3(fleet)}
    e = ex.confirm(ledger, fleet, "gosvc", "accept-both", manual=True, peer_keys_sha3=None, now=now, actor=ACTOR)
    assert e["data"]["out_of_order"] is False and e["data"]["manual"] is True
    sha = "c" * 64
    e = ex.confirm(ledger, fleet, "gosvc", "accept-both", manual=True, peer_keys_sha3=sha, now=now, actor=ACTOR)
    assert e["data"]["out_of_order"] is False and e["data"]["peer_keys_sha3"] == sha  # same mode: not a step
    e = ex.confirm(ledger, fleet, "gosvc", "classical", manual=True, peer_keys_sha3=None, now=now, actor=ACTOR)
    assert e["data"]["out_of_order"] is True  # a downgrade
    e = ex.confirm(ledger, fleet, "gosvc", "hybrid-only", manual=True, peer_keys_sha3=None, now=now, actor=ACTOR)
    assert e["data"]["out_of_order"] is True  # ahead of the plan
    for bad in (("nosuch", "accept-both", None), ("svc", "turbo", None), ("svc", "accept-both", "xyz")):
        with pytest.raises(ValueError):
            ex.confirm(ledger, fleet, bad[0], bad[1], manual=False, peer_keys_sha3=bad[2], now=now, actor=ACTOR)


def test_refresh_records_merge(tmp_path, monkeypatch):
    fleet, ledger = make_env(tmp_path, monkeypatch, {"svc": _svc("svc", "o/r")})
    forge = FakeForge(str(tmp_path / "forge"))
    url = forge.create_pr("o/r", "aegis/svc/pqc-staged", "main", "t", "b")
    ledger.append("pr_opened", {"service": "svc", "kind": "code", "url": url, "branch": "aegis/svc/pqc-staged"},
                  ACTOR)
    assert ex.refresh(ledger, fleet, forge) == [{"url": url, "state": "open"}]
    assert _kinds(ledger)[-1] == "pr_opened"
    forge.merge(url)
    assert ex.refresh(ledger, fleet, forge) == [{"url": url, "state": "merged"}]
    assert ledger.entries()[-1]["kind"] == "pr_merged" and ledger.entries()[-1]["data"] == {"url": url}
    assert ex.refresh(ledger, fleet, forge) == []
    assert state_from_ledger(ledger.entries(), fleet).code_pr == {"svc": "merged"}
    assert Action("svc", "mode", "accept-both", ()) in ex.next_actions(fleet, ledger, time.time())


def test_override_and_edge_decisions(tmp_path, monkeypatch):
    services = {"sig": _svc("sig", "u1"), "ver": _svc("ver", "u2", roles=("verifier",))}
    fleet, ledger = make_env(tmp_path, monkeypatch, services)
    e = ex.override(ledger, "sig", "all verifiers listed by the platform team", ACTOR)
    assert e["kind"] == "override" and e["data"] == {
        "signer": "sig", "what": "external-verifiers", "reason": "all verifiers listed by the platform team",
        "graph_sha3": graph_sha3(fleet)}
    with pytest.raises(ValueError):
        ex.override(ledger, "sig", "  ", ACTOR)
    with pytest.raises(ValueError):
        ex.override(ledger, "ver", "reason", ACTOR)
    e = ex.edge_accept(ledger, "ver", "sig", ACTOR)
    g = graph_sha3(fleet)
    assert e["kind"] == "edge_confirmed" and e["data"] == {"verifier": "ver", "signer": "sig", "graph_sha3": g}
    e = ex.edge_reject(ledger, "ver", "sig", ACTOR)
    assert e["kind"] == "edge_rejected" and e["data"] == {"verifier": "ver", "signer": "sig", "graph_sha3": g}
    with pytest.raises(ValueError):
        ex.edge_accept(ledger, "ver", "ver", ACTOR)
    st = state_from_ledger(ledger.entries(), fleet)
    assert st.overrides == {"sig": "all verifiers listed by the platform team"} and ("ver", "sig") in st.rejected


def test_push_then_crash_recovers_without_model_calls(tmp_path, monkeypatch):
    """The branch was pushed from this work directory, then create_pr failed: the retry proves the remote branch is
    ours (local ref == remote), opens the PR and records it with no model call."""
    from aegis.fleet.forge import ForgeError
    repo = _origin(tmp_path, "svc")
    fleet, ledger = make_env(tmp_path, monkeypatch, {"svc": _svc("svc", repo)})
    forge = FakeForge(str(tmp_path / "forge"))
    real = forge.create_pr

    def boom(*a, **k):
        raise ForgeError("network down")
    monkeypatch.setattr(forge, "create_pr", boom)
    (res,) = _run(fleet, ledger, forge, [_code("svc")], tmp_path, _reference())
    assert "error" in res and _branches(repo) == ["aegis/svc/pqc-staged"] and _prs(forge) == []
    assert "pr_opened" not in _kinds(ledger)
    monkeypatch.setattr(forge, "create_pr", real)
    (res,) = _run(fleet, ledger, forge, [_code("svc")], tmp_path, _never)
    head = _git("rev-parse", "aegis/svc/pqc-staged", cwd=repo).strip()
    (pr,) = _prs(forge)
    assert res["pr"] == pr["url"] and res["head_sha"] == head
    assert ledger.entries()[-1]["data"] == {"service": "svc", "kind": "code", "url": pr["url"],
                                            "branch": "aegis/svc/pqc-staged", "head_sha": head}


def _foreign_branch(tmp_path, repo, branch="aegis/svc/pqc-staged"):
    other = tmp_path / "foreign"
    _git("clone", repo, str(other), cwd=tmp_path)
    _git("switch", "-c", branch, cwd=other)
    (other / "foreign.txt").write_text("not ours\n")
    _git("add", "foreign.txt", cwd=other)
    _git("commit", "-m", "foreign", cwd=other)
    _git("push", "origin", branch, cwd=other)
    return _git("rev-parse", "HEAD", cwd=other).strip()


def test_foreign_remote_branch_is_a_conflict_without_model_calls(tmp_path, monkeypatch):
    repo = _origin(tmp_path, "svc")
    fleet, ledger = make_env(tmp_path, monkeypatch, {"svc": _svc("svc", repo)})
    forge = FakeForge(str(tmp_path / "forge"))
    foreign = _foreign_branch(tmp_path, repo)
    (res,) = _run(fleet, ledger, forge, [_code("svc")], tmp_path, _never)
    assert "conflict" in res and _prs(forge) == [] and _kinds(ledger) == ["genesis"]
    # an open PR on a branch this work directory did not push is not adopted either
    forge.create_pr(repo, "aegis/svc/pqc-staged", "main", "someone", "else")
    (res,) = _run(fleet, ledger, forge, [_code("svc")], tmp_path, _never)
    assert "conflict" in res and _kinds(ledger) == ["genesis"]
    assert _git("rev-parse", "aegis/svc/pqc-staged", cwd=repo).strip() == foreign


def _fake_run(stray=False):
    """Orchestrator.run stand-in: one SHIP item changing signer/service.py, adding a test, the helper, the bundle."""
    def run(self, repo, out_dir, only=None):
        tree = os.path.join(out_dir, "tree")
        shutil.copytree(repo, tree, ignore=shutil.ignore_patterns(".git"))
        with open(os.path.join(tree, "signer", "service.py"), "a") as f:
            f.write("\n# patched\n")
        files = ("tests/test_new.py", "signer/aegis_pqc_rollout.py", ".aegis/attestations/wi-1.json")
        for rel in files + (("stray.txt",) if stray else ()):
            os.makedirs(os.path.dirname(os.path.join(tree, rel)) or tree, exist_ok=True)
            with open(os.path.join(tree, rel), "w") as f:
                f.write("x\n")
        diff = "--- a/signer/service.py\n+++ b/signer/service.py\n@@ -1 +1,2 @@\n x\n+# patched\n"
        return {"items": [{"id": "wi-1", "directory": "signer", "verdict": "SHIP", "applied_diff": diff,
                           "gate": {"new_tests": ["tests/test_new.py"]}, "rollout_helper": "signer/aegis_pqc_rollout.py",
                           "pr": {"summary": "s"}}]}
    return run


@pytest.mark.parametrize("stray", [False, True])
def test_pushed_paths_come_from_the_run_record(tmp_path, monkeypatch, stray):
    from aegis.remediate import orchestrator as orch
    monkeypatch.setattr(orch.Orchestrator, "run", _fake_run(stray))
    repo = _origin(tmp_path, "svc")
    fleet, ledger = make_env(tmp_path, monkeypatch, {"svc": _svc("svc", repo)})
    forge = FakeForge(str(tmp_path / "forge"))
    (res,) = _run(fleet, ledger, forge, [_code("svc")], tmp_path, object())  # the fake run never calls the port
    if stray:
        assert "stray.txt" in " ".join(res["hold"]) and _branches(repo) == [] and _prs(forge) == []
        assert ledger.entries()[-1]["kind"] == "hold"
    else:
        pushed = sorted(_git("diff", "--name-only", "main", "aegis/svc/pqc-staged", cwd=repo).split())
        assert pushed == [".aegis/attestations/wi-1.json", "signer/aegis_pqc_rollout.py", "signer/service.py",
                          "tests/test_new.py"]


def _counting_run(calls, mutate=None, new_tests=("tests/test_new.py",)):
    """_fake_run with a call counter; `mutate(tree)` damages the shipped tree after it is built."""
    base = _fake_run()

    def run(self, repo, out_dir, only=None):
        calls.append(repo)
        rec = base(self, repo, out_dir, only)
        rec["items"][0]["gate"]["new_tests"] = list(new_tests)
        if mutate:
            mutate(os.path.join(out_dir, "tree"))
        return rec
    return run


def _delete_a_file(tree):
    os.unlink(os.path.join(tree, "verifier", "__init__.py"))


def _link_test(tree):
    shutil.rmtree(os.path.join(tree, "link"), ignore_errors=True)  # copytree followed the symlink
    os.makedirs(os.path.join(tree, "link"))
    with open(os.path.join(tree, "link", "test_x.py"), "w") as f:
        f.write("x\n")


@pytest.mark.parametrize("case", ["deletion", "missing", "symlink"])
def test_post_model_failures_hold_and_do_not_rerun_the_model(tmp_path, monkeypatch, case):
    """A failure after the orchestrator spent model calls is a HOLD on the repo head, so the next run skips the
    service until the head moves (it used to be a bare error that re-ran the model every time)."""
    from aegis.remediate import orchestrator as orch
    calls = []
    if case == "deletion":
        run = _counting_run(calls, _delete_a_file)
    elif case == "missing":
        run = _counting_run(calls, new_tests=("tests/test_new.py", "tests/ghost.py"))
        real = ex._changed_files
        monkeypatch.setattr(ex, "_changed_files", lambda a, b: real(a, b) | {"tests/ghost.py"})
    else:
        run = _counting_run(calls, _link_test, new_tests=("tests/test_new.py", "link/test_x.py"))
    monkeypatch.setattr(orch.Orchestrator, "run", run)
    repo = _origin(tmp_path, "svc")
    if case == "symlink":  # the default branch has link -> signer, so a shipped link/... path goes through a symlink
        seed = tmp_path / "seed-svc"
        os.symlink("signer", seed / "link")
        _git("add", "link", cwd=seed)
        _git("commit", "-m", "link", cwd=seed)
        _git("push", repo, "main", cwd=seed)
    fleet, ledger = make_env(tmp_path, monkeypatch, {"svc": _svc("svc", repo)})
    forge = FakeForge(str(tmp_path / "forge"))
    (res,) = _run(fleet, ledger, forge, [_code("svc")], tmp_path, object())
    want = {"deletion": "deletes files", "missing": "shipped file missing", "symlink": "symlink"}[case]
    assert "error" not in res and want in " ".join(res["hold"]), res
    entry = ledger.entries()[-1]
    assert entry["kind"] == "hold" and entry["data"]["head"] == _git("rev-parse", "main", cwd=repo).strip()
    assert _branches(repo) == [] and _prs(forge) == []
    (res,) = _run(fleet, ledger, forge, [_code("svc")], tmp_path, object())
    assert res["skipped"] == "repo unchanged since hold" and len(calls) == 1


def test_deleted_remote_branch_ignores_stale_lease(tmp_path, monkeypatch):
    """A merged peer-keys PR whose branch was deleted: the next rotation pushes with the must-not-exist lease."""
    rv = _origin(tmp_path, "ver", src=None)
    services = {"sig": _svc("sig", "u1"), "sig2": _svc("sig2", "u2", keys_=(ED2,)),
                "ver": _svc("ver", rv, roles=("verifier",), peer_keys_config={"file": "deploy/peer-keys.json"})}
    fleet, ledger = make_env(tmp_path, monkeypatch, services, [Trust("ver", "sig"), Trust("ver", "sig2")])
    forge = FakeForge(str(tmp_path / "forge"))
    keys.add_key(ledger, fleet, "sig", b"\x01" * 1952, None, ACTOR)
    act = [Action("ver", "peer_keys", None, ())]
    (first,) = _run(fleet, ledger, forge, act, tmp_path, _never)
    br = "aegis/ver/pqc-peer-keys"
    _git("update-ref", "refs/heads/main", f"refs/heads/{br}", cwd=rv)  # merged
    _git("branch", "-D", br, cwd=rv)  # and the branch deleted
    forge.merge(first["pr"])
    ex.refresh(ledger, fleet, forge, actor=ACTOR)
    keys.add_key(ledger, fleet, "sig2", b"\x02" * 1952, None, ACTOR)
    (res,) = _run(fleet, ledger, forge, act, tmp_path, _never)
    assert "pr" in res and res["pr"] != first["pr"], res
    assert json.loads(_git("show", f"{br}:deploy/peer-keys.json", cwd=rv)) == {ED: "01" * 1952, ED2: "02" * 1952}


def test_concurrent_refresh_records_once(tmp_path, monkeypatch):
    fleet, ledger = make_env(tmp_path, monkeypatch, {"svc": _svc("svc", "o/r")})
    forge = FakeForge(str(tmp_path / "forge"))
    url = forge.create_pr("o/r", "aegis/svc/pqc-staged", "main", "t", "b")
    ledger.append("pr_opened", {"service": "svc", "kind": "code", "url": url, "branch": "aegis/svc/pqc-staged"},
                  ACTOR)
    forge.merge(url)
    real, inner = forge.pr_state, []

    def racing(u):  # another refresh records the merge while this one waits on the forge
        if not inner:
            inner.append(True)
            ex.refresh(ledger, fleet, forge, actor=ACTOR)
        return real(u)
    monkeypatch.setattr(forge, "pr_state", racing)
    ex.refresh(ledger, fleet, forge, actor=ACTOR)
    assert _kinds(ledger).count("pr_merged") == 1


def test_run_bytes_timeout_is_a_forge_error(monkeypatch):
    from aegis.fleet.forge import ForgeError

    def slow(*a, **k):
        raise subprocess.TimeoutExpired("git", 120)
    monkeypatch.setattr(ex.subprocess, "run", slow)
    with pytest.raises(ForgeError):
        ex._run_bytes(["git", "show", "x"])


def test_only_graph_ack_unblocks_a_graph_change_not_other_operator_entries(tmp_path, monkeypatch):
    import dataclasses
    from aegis.fleet import ledger as L
    services = {"sig": _svc("sig", "u1"), "ver": _svc("ver", "u2", roles=("verifier",)),
                "gov": _svc("gov", "u3", roles=("verifier",), language="Go")}
    fleet, ledger = make_env(tmp_path, monkeypatch, services, [Trust("ver", "sig"), Trust("gov", "sig")])
    assert ledger.entries()[0]["data"]["graph_sha3"] == graph_sha3(fleet)
    edited = dataclasses.replace(fleet, trust=fleet.trust[:1])  # someone deletes the gov <- sig edge
    led2 = L.Ledger(ledger.fleet_dir, edited)
    blocked = [a for a in ex.next_actions(edited, led2, time.time()) if a.kind == "mode"]
    assert blocked and all(planner.GRAPH_CHANGED in a.blocked_by for a in blocked)
    # a routine operator entry records the graph for audit but is not a review: the step it reports was blocked
    # (so out_of_order), and the graph change still blocks every mode step afterwards
    e = ex.confirm(led2, edited, "gov", "accept-both", manual=True, peer_keys_sha3=None, now=time.time(), actor=ACTOR)
    assert e["data"]["out_of_order"] is True and e["data"]["graph_sha3"] == graph_sha3(edited)
    ex.override(led2, "sig", "platform team list", ACTOR)
    still = [a for a in ex.next_actions(edited, led2, time.time()) if a.kind == "mode"]
    assert still and all(planner.GRAPH_CHANGED in a.blocked_by for a in still)
    edited2 = dataclasses.replace(edited, trust=())
    led3 = L.Ledger(ledger.fleet_dir, edited2)
    assert any(planner.GRAPH_CHANGED in a.blocked_by for a in ex.next_actions(edited2, led3, time.time()))
    e = ex.graph_ack(led3, ACTOR)
    assert e["kind"] == "graph_ack" and e["data"] == {"graph_sha3": graph_sha3(edited2)}
    assert all(planner.GRAPH_CHANGED not in a.blocked_by for a in ex.next_actions(edited2, led3, time.time()))
    n = len(ledger.entries())
    assert ex.graph_ack(led3, ACTOR) is None and len(ledger.entries()) == n


class _FlakyForge(FakeForge):
    """FakeForge whose push_branch (or create_pr) raises a ForgeError the first `fail` times."""

    def __init__(self, root, op="push_branch", fail=1):
        super().__init__(root)
        self.op, self.fail = op, fail

    def _maybe_fail(self):
        if self.fail:
            self.fail -= 1
            raise ex.ForgeError("forge unavailable")

    def push_branch(self, *a, **k):
        if self.op == "push_branch":
            self._maybe_fail()
        return super().push_branch(*a, **k)

    def create_pr(self, *a, **k):
        if self.op == "create_pr":
            self._maybe_fail()
        return super().create_pr(*a, **k)


@pytest.mark.parametrize("op", ["push_branch", "create_pr"])
def test_forge_failure_after_ship_retries_push_without_model_calls(tmp_path, monkeypatch, op):
    from aegis.remediate import orchestrator as orch
    calls = []
    monkeypatch.setattr(orch.Orchestrator, "run", _counting_run(calls))
    repo = _origin(tmp_path, "svc")
    fleet, ledger = make_env(tmp_path, monkeypatch, {"svc": _svc("svc", repo)})
    forge = _FlakyForge(str(tmp_path / "forge"), op)
    built = []

    def ports(sid):
        built.append(sid)
        return object()
    (res,) = _run(fleet, ledger, forge, [_code("svc")], tmp_path, ports)
    assert "forge unavailable" in res["error"] and len(calls) == 1 and _prs(forge) == []
    assert "pr_opened" not in _kinds(ledger) and "hold" not in _kinds(ledger)
    (res,) = _run(fleet, ledger, forge, [_code("svc")], tmp_path, ports, max_repos=0)  # reuse is not a model run
    assert len(calls) == 1 and built == ["svc"] and res.get("pr") and len(_prs(forge)) == 1, res
    assert ledger.entries()[-1]["kind"] == "pr_opened"
    marker = tmp_path / "work" / "runs" / "svc" / ex.SHIPPED_FILE
    # push failed: the saved SHIP is pushed again; PR creation failed: the pushed branch is adopted (recovery)
    assert bool(res.get("reused_run")) == (op == "push_branch") and bool(res.get("existing")) == (op == "create_pr")
    assert not marker.exists()
    pushed = sorted(_git("diff", "--name-only", "main", "aegis/svc/pqc-staged", cwd=repo).split())
    assert pushed == [".aegis/attestations/wi-1.json", "signer/aegis_pqc_rollout.py", "signer/service.py",
                      "tests/test_new.py"]


def test_saved_ship_is_discarded_when_the_head_moves(tmp_path, monkeypatch):
    from aegis.remediate import orchestrator as orch
    calls = []
    monkeypatch.setattr(orch.Orchestrator, "run", _counting_run(calls))
    repo = _origin(tmp_path, "svc")
    fleet, ledger = make_env(tmp_path, monkeypatch, {"svc": _svc("svc", repo)})
    forge = _FlakyForge(str(tmp_path / "forge"))
    (res,) = _run(fleet, ledger, forge, [_code("svc")], tmp_path, object())
    assert "error" in res and len(calls) == 1
    seed = tmp_path / "seed-svc"
    (seed / "NEWS").write_text("moved\n")
    _git("add", "NEWS", cwd=seed)
    _git("commit", "-m", "move", cwd=seed)
    _git("push", repo, "main", cwd=seed)
    (res,) = _run(fleet, ledger, forge, [_code("svc")], tmp_path, object())
    assert len(calls) == 2 and res["pr"]


def test_port_refused_is_a_structured_budget_error_without_a_model_run(tmp_path, monkeypatch):
    from aegis.remediate import orchestrator as orch
    calls = []
    monkeypatch.setattr(orch.Orchestrator, "run", _counting_run(calls))
    repo = _origin(tmp_path, "svc")
    fleet, ledger = make_env(tmp_path, monkeypatch, {"svc": _svc("svc", repo)})

    def refuse(sid):
        raise ex.PortRefused(f"budget used for {sid}")
    (res,) = _run(fleet, ledger, FakeForge(str(tmp_path / "forge")), [_code("svc")], tmp_path, refuse)
    assert res["error"] == "budget used for svc" and res["error_kind"] == "budget"
    assert calls == [] and _kinds(ledger) == ["genesis"]
