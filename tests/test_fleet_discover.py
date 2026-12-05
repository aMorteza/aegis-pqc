"""Suggested edges (spec section 2)."""
import base64
import json
import subprocess

import pytest

from aegis.fleet import discover
from aegis.fleet.manifest import Service, Trust
from aegis.fleet.state import FleetState, state_from_ledger
from tests._fleet_helpers import ACTOR, ledger_fleet, make_env

RAW = bytes(range(1, 33))
HEX = RAW.hex()
D = dict(repo="r", path=".", language="Python", external_verifiers="none", self_verifies=False,
         mode_config=None, peer_keys_config=None)


def _svcs():
    return {
        "s": Service(id="s", roles=frozenset({"signer"}), signer_ed25519_public_keys=(HEX,),
                     max_signature_lifetime_s=60, **D),
        "v": Service(id="v", roles=frozenset({"verifier"}), signer_ed25519_public_keys=(),
                     max_signature_lifetime_s=0, **D),
        "w": Service(id="w", roles=frozenset({"verifier"}), signer_ed25519_public_keys=(),
                     max_signature_lifetime_s=0, **D),
    }


def _fleet():
    return ledger_fleet(["a"], ["b"], _svcs())


def repo(tmp_path, name, files, track=True):
    r = tmp_path / name
    n = 0
    while r.exists():
        n += 1
        r = tmp_path / f"{name}{n}"
    r.mkdir()
    subprocess.run(["git", "-C", str(r), "init", "-q"], check=True)
    for rel, content in files.items():
        p = r / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content if isinstance(content, bytes) else content.encode())
    if track:
        subprocess.run(["git", "-C", str(r), "add", "-A"], check=True)
    return str(r)


def run(tmp_path, v_files, s_files=None, **kw):
    co = {"v": repo(tmp_path, "v", v_files, **kw), "s": repo(tmp_path, "s", s_files or {"a.py": "x = 1\n"})}
    return discover.suggest(_fleet(), co, FleetState())


def _pem():
    b = base64.b64encode(bytes.fromhex("302a300506032b6570032100") + RAW).decode()
    return f"-----BEGIN PUBLIC KEY-----\n{b}\n-----END PUBLIC KEY-----\n"


@pytest.mark.parametrize("name,content", [
    ("hex", f'KEY = "{HEX.upper()}"\n'),
    ("b64", f'KEY = "{base64.b64encode(RAW).decode()}"\n'),
    ("b64_nopad", f'KEY = "{base64.b64encode(RAW).decode().rstrip("=")}"\n'),
    ("urlsafe", f'KEY = "{base64.urlsafe_b64encode(RAW).decode()}"\n'),
    ("pem", f"x\n{_pem()}"),
    ("pem_escaped", 'K = "-----BEGIN PUBLIC KEY-----\\n' + _pem().split("\n")[1][:30] + "\\n"
     + _pem().split("\n")[1][30:] + '\\n-----END PUBLIC KEY-----\\n"\n'),
])
def test_key_literal_suggests_edge(tmp_path, name, content):
    out = run(tmp_path, {"cfg.txt": content})
    assert [(e["verifier"], e["signer"]) for e in out] == [("v", "s")]
    assert out[0]["evidence"][0]["kind"] == "ed25519_key_literal"


def test_longer_hex_and_own_repo_not_flagged(tmp_path):
    assert run(tmp_path, {"a.txt": HEX + "ff\n"}) == []
    co = {"v": repo(tmp_path, "v", {"a": "x"}), "s": repo(tmp_path, "s", {"k.txt": HEX})}
    assert discover.suggest(_fleet(), co, FleetState()) == []


def test_peer_keys_file_kind(tmp_path):
    out = run(tmp_path, {"peer.json": json.dumps({HEX: "ab" * 4})})
    assert [e["kind"] for e in out[0]["evidence"]] == ["peer_keys_file"]


def test_jwt_iss_suggests_edge(tmp_path):
    s = {"issue.py": 'tok = jwt.encode({"iss": "billing-svc", "kid": "k1", "sub": "x"}, key)\n'}
    v = {"check.py": 'if claims["iss"] == "billing-svc":\n    pass\njwt.decode(t, issuer="other-svc")\n'
                     'if hdr.get("kid") == "k1":\n    pass\n'}
    out = run(tmp_path, v, s)
    assert [(e["verifier"], e["signer"]) for e in out] == [("v", "s")]
    assert out[0]["evidence"] == [{"kind": "jwt_iss_kid", "file": "check.py", "line": 1}]  # k1 is too short


def test_jwt_no_match_or_verifier_issues_only(tmp_path):
    s = {"issue.py": 'x = {"iss": "billing-svc"}\n'}
    assert run(tmp_path, {"c.py": 'if c["iss"] == "other-svc": pass\n'}, s) == []


def test_declared_or_rejected_not_resuggested(tmp_path):
    co = {"v": repo(tmp_path, "v", {"k": HEX}), "w": repo(tmp_path, "w", {"k": HEX}),
          "s": repo(tmp_path, "s", {"a": "x"})}
    st = FleetState(edges={("v", "s")}, rejected={("w", "s")})
    assert discover.suggest(_fleet(), co, st) == []
    assert [(e["verifier"], e["signer"]) for e in discover.suggest(_fleet(), co, FleetState())] == \
        [("v", "s"), ("w", "s")]


def test_roles_respected(tmp_path):
    f = _fleet()
    co = {"s": repo(tmp_path, "s", {"k": HEX}), "v": repo(tmp_path, "v", {"k": HEX})}
    out = discover.suggest(f, co, FleetState())
    assert all(e["verifier"] != "s" and e["signer"] != "v" for e in out)


def test_evidence_has_file_and_line(tmp_path):
    out = run(tmp_path, {"z/b.txt": f"a\n\n{HEX}\n", "a.txt": f"{HEX}\nx\n{HEX}\n"})
    assert out[0]["evidence"] == [{"kind": "ed25519_key_literal", "file": "a.txt", "line": 1},
                                  {"kind": "ed25519_key_literal", "file": "a.txt", "line": 3},
                                  {"kind": "ed25519_key_literal", "file": "z/b.txt", "line": 3}]


def test_untracked_and_large_files_ignored(tmp_path):
    assert run(tmp_path, {"k.txt": HEX}, track=False) == []
    big = (b"x" * discover.MAX_BYTES) + HEX.encode()
    assert run(tmp_path, {"big.txt": big}) == []
    assert run(tmp_path, {"bin.dat": b"\0\0" + HEX.encode()}) == []


def test_record_skips_open(tmp_path, monkeypatch):
    fleet, led = make_env(tmp_path, monkeypatch, _svcs())
    sug = [{"verifier": "v", "signer": "s", "evidence": [{"kind": "jwt_iss_kid", "file": "a", "line": 1}]},
           {"verifier": "w", "signer": "s", "evidence": []}]
    assert len(discover.record(led, sug, ACTOR)) == 2
    assert discover.record(led, sug, ACTOR) == []
    kinds = [e["kind"] for e in led.entries()]
    assert kinds.count("edge_suggested") == 2
    st = state_from_ledger(led.entries(), fleet)
    assert st.suggested_open == {("v", "s"), ("w", "s")}


def _mono_fleet(a_path="svc/a", b_path="svc/b"):
    svcs = _svcs()
    svcs["s"] = Service(**{**svcs["s"].__dict__, "path": a_path})
    svcs["v"] = Service(**{**svcs["v"].__dict__, "path": b_path})
    return ledger_fleet(["a"], ["b"], svcs)


def test_monorepo_disjoint_paths(tmp_path):
    r = repo(tmp_path, "mono", {"svc/a/key.txt": HEX, "svc/b/cfg.txt": f"x\n{HEX}\n", "other/k.txt": HEX})
    out = discover.suggest(_mono_fleet(), {"s": r, "v": r}, FleetState())
    assert [(e["verifier"], e["signer"]) for e in out] == [("v", "s")]
    assert out[0]["evidence"] == [{"kind": "ed25519_key_literal", "file": "svc/b/cfg.txt", "line": 2}]


def test_monorepo_signer_own_key_not_flagged(tmp_path):
    r = repo(tmp_path, "mono", {"svc/a/key.txt": HEX, "svc/b/app.py": "x = 1\n"})
    assert discover.suggest(_mono_fleet(), {"s": r, "v": r}, FleetState()) == []


def test_monorepo_nested_paths_deepest_wins(tmp_path):
    r = repo(tmp_path, "mono", {"svc/b/inner/key.txt": HEX, "svc/b/cfg.txt": "x\n"})
    # signer nested inside the verifier: its files belong to the signer, not the verifier
    assert discover.suggest(_mono_fleet("svc/b/inner", "svc/b"), {"s": r, "v": r}, FleetState()) == []
    # verifier nested inside the signer: only its own subtree is the verifier's evidence
    r2 = repo(tmp_path, "mono2", {"svc/a/top.txt": HEX, "svc/a/b/cfg.txt": HEX})
    out = discover.suggest(_mono_fleet("svc/a", "svc/a/b"), {"s": r2, "v": r2}, FleetState())
    assert [e["file"] for e in out[0]["evidence"]] == ["svc/a/b/cfg.txt"]


def test_unterminated_pem_begin_is_fast(tmp_path):
    import time
    body = "-----BEGIN PUBLIC KEY-----" * (1_000_000 // 26)
    r = repo(tmp_path, "dos", {"x.txt": body})
    t = time.time()
    out = discover.suggest(_fleet(), {"v": r, "s": repo(tmp_path, "s", {"a": "x"})}, FleetState())
    assert out == [] and time.time() - t < 2


def test_git_failure_raises_naming_service(tmp_path):
    with pytest.raises(discover.DiscoverError, match="'v'"):
        discover.suggest(_fleet(), {"v": str(tmp_path / "missing"), "s": repo(tmp_path, "s", {"a": "x"})},
                         FleetState())


def test_record_caps_evidence(tmp_path, monkeypatch):
    fleet, led = make_env(tmp_path, monkeypatch, _svcs())
    ev = [{"kind": "ed25519_key_literal", "file": "d/" * 300 + f"f{i}.txt", "line": i} for i in range(50)]
    (e,) = discover.record(led, [{"verifier": "v", "signer": "s", "evidence": ev}], ACTOR)
    got = e["data"]["evidence"]
    assert len(got) == discover.EVIDENCE_MAX_ITEMS == 20
    assert all(len(x["file"]) == discover.EVIDENCE_MAX_CHARS == 200 and x["line"] == i for i, x in enumerate(got))
