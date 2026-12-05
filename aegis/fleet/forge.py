"""Forge client: the only code that pushes branches and opens pull requests (spec sections 4 and 9).

`GhCliForge` shells out to `git` and `gh` with the operator's own login and git identity. Every subprocess call
uses an argument list, no shell, an explicit return-code check and a timeout; tokens and the environment are never
logged. `FakeForge` keeps pull requests in `root/prs.json` and pushes to the checkout's real (local bare) origin.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import tempfile
from typing import Protocol

BRANCH_RE = re.compile(
    r"^aegis/[a-z0-9][a-z0-9._-]{0,62}/pqc-(staged|mode-(classical|accept-both|sign-hybrid|hybrid-only)|peer-keys)$"
)
TITLE_MAX = 256
TIMEOUT = 120


class ForgeError(RuntimeError):
    pass


class ForgeClient(Protocol):
    def find_pr(self, repo: str, branch: str) -> dict | None: ...
    def push_branch(self, checkout: str, branch: str, message: str) -> None: ...
    def create_pr(self, repo: str, branch: str, base: str, title: str, body: str) -> str: ...
    def pr_state(self, url: str) -> str: ...


def validate_branch(branch: str) -> str:
    if not isinstance(branch, str) or not BRANCH_RE.match(branch):
        raise ValueError(f"refusing branch name: {branch!r}")
    return branch


def _run(argv: list[str], cwd: str | None = None) -> str:
    try:
        p = subprocess.run(argv, cwd=cwd, shell=False, check=False, capture_output=True, text=True, timeout=TIMEOUT)
    except subprocess.TimeoutExpired as e:
        raise ForgeError(f"{argv[0]} {argv[1] if len(argv) > 1 else ''} timed out") from e
    if p.returncode != 0:
        raise ForgeError(f"{argv[0]} {argv[1] if len(argv) > 1 else ''} failed ({p.returncode}): {(p.stderr or '').strip()[:500]}")
    return p.stdout


def _git_push_branch(checkout: str, branch: str, message: str) -> None:
    """Create/reset `branch` at the checkout's HEAD, commit all changes, force-with-lease push to origin."""
    validate_branch(branch)
    git = ["git", "-C", checkout]
    _run(git + ["switch", "-C", branch])
    _run(git + ["add", "-A"])
    staged = subprocess.run(git + ["diff", "--cached", "--quiet"], shell=False, check=False,
                            capture_output=True, timeout=TIMEOUT)
    if staged.returncode == 1:
        _run(git + ["commit", "-m", message])
    elif staged.returncode != 0:
        raise ForgeError("git diff failed")
    _run(git + ["push", "--force-with-lease", "origin", f"refs/heads/{branch}:refs/heads/{branch}"])


class GhCliForge:
    def find_pr(self, repo: str, branch: str) -> dict | None:
        validate_branch(branch)
        out = _run(["gh", "pr", "list", "--repo", repo, "--head", branch, "--state", "open",
                    "--json", "url,state"])
        items = json.loads(out or "[]")
        if not items:
            return None
        return {"url": items[0]["url"], "state": str(items[0]["state"]).lower()}

    def push_branch(self, checkout: str, branch: str, message: str) -> None:
        _git_push_branch(checkout, branch, message)

    def create_pr(self, repo: str, branch: str, base: str, title: str, body: str) -> str:
        validate_branch(branch)
        if not base or base.startswith("-"):
            raise ValueError("bad base branch")
        title = title[:TITLE_MAX]
        fd, tmp = tempfile.mkstemp(prefix="aegis-pr-", suffix=".md")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(body)
            out = _run(["gh", "pr", "create", "--repo", repo, "--head", branch, "--base", base,
                        "--title", title, "--body-file", tmp])
        finally:
            os.unlink(tmp)
        lines = out.strip().splitlines()
        return lines[-1].strip() if lines else ""

    def pr_state(self, url: str) -> str:
        out = _run(["gh", "pr", "view", url, "--json", "state"])
        return str(json.loads(out)["state"]).lower()


class FakeForge:
    def __init__(self, root: str):
        self.root = root
        os.makedirs(root, exist_ok=True)
        self._path = os.path.join(root, "prs.json")

    def _load(self) -> list[dict]:
        if not os.path.exists(self._path):
            return []
        with open(self._path, encoding="utf-8") as f:
            return json.load(f)

    def _save(self, prs: list[dict]) -> None:
        tmp = self._path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(prs, f, indent=2)
        os.replace(tmp, self._path)

    def find_pr(self, repo: str, branch: str) -> dict | None:
        validate_branch(branch)
        for p in self._load():
            if p["repo"] == repo and p["branch"] == branch and p["state"] == "open":
                return {"url": p["url"], "state": p["state"]}
        return None

    def push_branch(self, checkout: str, branch: str, message: str) -> None:
        _git_push_branch(checkout, branch, message)

    def create_pr(self, repo: str, branch: str, base: str, title: str, body: str) -> str:
        validate_branch(branch)
        prs = self._load()
        url = f"fake://{repo}/pull/{len(prs) + 1}"
        prs.append({"url": url, "repo": repo, "branch": branch, "base": base,
                    "title": title[:TITLE_MAX], "body": body, "state": "open"})
        self._save(prs)
        return url

    def pr_state(self, url: str) -> str:
        for p in self._load():
            if p["url"] == url:
                return p["state"]
        raise ForgeError(f"unknown pull request: {url}")

    def merge(self, url: str) -> None:
        prs = self._load()
        for p in prs:
            if p["url"] == url:
                p["state"] = "merged"
                self._save(prs)
                return
        raise ForgeError(f"unknown pull request: {url}")
