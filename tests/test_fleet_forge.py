import json
import subprocess

import pytest

from aegis.fleet import forge as forge_mod
from aegis.fleet.forge import FakeForge, GhCliForge

BR = "aegis/svc-a/pqc-staged"


def _git(*a, cwd):
    return subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True, text=True).stdout


@pytest.fixture
def repo(tmp_path):
    bare = tmp_path / "origin.git"
    _git("init", "--bare", "-b", "main", str(bare), cwd=tmp_path)
    co = tmp_path / "co"
    _git("clone", str(bare), str(co), cwd=tmp_path)
    for k, v in (("user.name", "T"), ("user.email", "t@example.com"), ("commit.gpgsign", "false")):
        _git("config", k, v, cwd=co)
    (co / "a.txt").write_text("1\n")
    _git("add", "-A", cwd=co)
    _git("commit", "-m", "init", cwd=co)
    _git("push", "origin", "HEAD:main", cwd=co)
    return bare, co


def test_find_create_state_merge_roundtrip(tmp_path):
    f = FakeForge(str(tmp_path / "forge"))
    assert f.find_pr("o/r", BR) is None
    url = f.create_pr("o/r", BR, "main", "t" * 300, "body")
    assert f.find_pr("o/r", BR) == {"url": url, "state": "open"}
    assert f.pr_state(url) == "open"
    f.merge(url)
    assert f.pr_state(url) == "merged"
    assert f.find_pr("o/r", BR) is None
    assert len(json.load(open(tmp_path / "forge" / "prs.json"))[0]["title"]) == 256


def test_fake_push_reaches_bare_repo_and_is_repeatable(tmp_path, repo):
    bare, co = repo
    f = FakeForge(str(tmp_path / "forge"))
    (co / "b.txt").write_text("new\n")
    f.push_branch(str(co), BR, "msg")
    assert BR in _git("branch", "--list", cwd=bare)
    assert "b.txt" in _git("ls-tree", "-r", "--name-only", BR, cwd=bare)
    (co / "b.txt").write_text("newer\n")
    f.push_branch(str(co), BR, "msg2")
    assert _git("show", f"{BR}:b.txt", cwd=bare) == "newer\n"


@pytest.mark.parametrize("bad", ["main", "aegis/../x/pqc-staged", "aegis/-x/pqc-staged", "aegis/a/pqc-staged;rm",
                                 "--upload-pack=x", "aegis/A/pqc-staged", "aegis/a/pqc-mode-evil"])
def test_bad_branch_refused(tmp_path, bad):
    with pytest.raises(ValueError):
        FakeForge(str(tmp_path)).push_branch(str(tmp_path), bad, "m")
    with pytest.raises(ValueError):
        GhCliForge().find_pr("o/r", bad)


def test_gh_calls_are_argument_lists(monkeypatch):
    calls = []

    def fake_run(argv, **kw):
        calls.append((argv, kw))
        out = {"list": "[]", "create": "https://x/pull/1\n", "view": '{"state": "MERGED"}'}[argv[2]]
        return subprocess.CompletedProcess(argv, 0, out, "")

    monkeypatch.setattr(forge_mod.subprocess, "run", fake_run)
    g = GhCliForge()
    assert g.find_pr("o/r", BR) is None
    assert g.create_pr("o/r", BR, "main", "T", "B") == "https://x/pull/1"
    assert g.pr_state("https://x/pull/1") == "merged"
    for argv, kw in calls:
        assert isinstance(argv, list) and kw["shell"] is False and kw["timeout"] and kw["check"] is False
    create = calls[1][0]
    assert "--body-file" in create and "B" not in create
    assert calls[0][0][:3] == ["gh", "pr", "list"] and "--head" in calls[0][0]
