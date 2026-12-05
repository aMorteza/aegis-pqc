"""Fleet executor: turns planner actions into pull requests and ledger entries (fleet planner design, sections 3-6).

`next_actions` folds the ledger and plans. `execute` performs allowed actions (dry run by default: no ledger entry, no
forge call, no model call; it still clones or fetches into the work directory to count work items). `refresh` records
merges and closes. `confirm`, `override`, `edge_accept` and `edge_reject` append operator-only entries (one
passphrase prompt each). Writer entries (`pr_opened`, `pr_merged`, `pr_closed`, `hold`) use the caller's `actor`.

Work directory: `<workdir>/<service>` is that service's clone (several services of a monorepo get a clone each),
reset to the origin default branch before every action; `<workdir>/runs/<service>` holds the orchestrator output;
`<workdir>/peer-keys/<service>.json` holds peer-key files for verifiers without `peer_keys_config`. A service's
`path`, and the `file` of its `mode_config` / `peer_keys_config`, are relative to the repository root.

Branches are leased: a re-push passes the `head_sha` of the latest `pr_opened` recorded for that branch as the
expected remote sha (none recorded: the branch must not exist), so a branch someone else moved is never overwritten
(`{"conflict": ...}`, nothing recorded). A code action first adopts an open pull request the ledger does not know (a
crash after `create_pr`): it is recorded with no model call. A crash between push and `create_pr` therefore leaves a
branch with no recorded lease, and the retry reports a conflict for the operator to resolve.
"""
from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess

from ..attest import canonical_json
from . import config_edit, keys, planner
from .forge import _GIT_SAFE, ForgeConflict, ForgeError, _run
from .state import MODES, rank, state_from_ledger

_HEX64 = re.compile(r"[0-9a-f]{64}")
_JUNK_DIRS = frozenset({".git", "__pycache__", ".pytest_cache", ".mypy_cache", ".venv", "node_modules", "target"})
MODE_VAR = "AEGIS_PQC_SIGNATURE_MODE"


class CheckoutError(RuntimeError):
    pass


# ---------------------------------------------------------------- planning and refresh

def next_actions(fleet, ledger, now):
    """Verify the ledger, fold it, and plan. No forge call (refresh is separate)."""
    ledger.verify()
    return planner.plan(fleet, state_from_ledger(ledger.entries(), fleet), now)


def refresh(ledger, fleet, forge, actor=None):
    """For each pull request opened and not yet merged or closed, ask the forge; record merged / closed.
    Returns [{"url", "state"}] for every pull request checked ({"url", "error"} when the forge failed).
    actor: for the writer entries (default: the OS user plus "cli")."""
    ledger.verify()
    if actor is None:
        from .ledger import actor as make_actor
        actor = make_actor("cli")
    last_open, terminal = {}, {}
    for e in ledger.entries():
        url = (e.get("data") or {}).get("url")
        if e["kind"] == "pr_opened":
            last_open[url] = e["seq"]
        elif e["kind"] in ("pr_merged", "pr_closed"):
            terminal[url] = e["seq"]
    out = []
    for url, seq in sorted(last_open.items(), key=lambda kv: kv[1]):
        if terminal.get(url, -1) > seq:
            continue
        try:
            state = forge.pr_state(url)
        except (ForgeError, ValueError) as err:
            out.append({"url": url, "error": str(err)})
            continue
        if state == "merged":
            ledger.append("pr_merged", {"url": url}, actor)
        elif state == "closed":
            ledger.append("pr_closed", {"url": url}, actor)
        out.append({"url": url, "state": state})
    return out


# ---------------------------------------------------------------- operator entries

def confirm(ledger, fleet, service, mode, *, manual: bool, peer_keys_sha3: str | None, now, actor):
    """Record what the operator says is deployed (`mode_confirmed`). Never refuses a truthful report: a downgrade,
    or a step the plan does not allow now, is recorded with out_of_order true. A non-Python service is always manual."""
    svc = fleet.services.get(service)
    if svc is None:
        raise ValueError(f"unknown service {service!r}")
    if mode not in MODES:
        raise ValueError(f"mode must be one of {list(MODES)}")
    if peer_keys_sha3 is not None:
        peer_keys_sha3 = str(peer_keys_sha3).lower()
        if not _HEX64.fullmatch(peer_keys_sha3):
            raise ValueError("peer_keys_sha3 must be 64 hex characters")
    ledger.verify()
    state = state_from_ledger(ledger.entries(), fleet)
    current = state.modes.get(service, ("classical", None))[0]
    if rank(mode) < rank(current):
        out_of_order = True
    elif mode == current:
        out_of_order = False
    else:
        step = [a for a in planner.plan(fleet, state, now)
                if a.service == service and a.kind == "mode" and a.target_mode == mode]
        out_of_order = not (step and step[0].allowed)
    data = {"service": service, "mode": mode, "manual": bool(manual) or svc.language.lower() != "python",
            "peer_keys_sha3": peer_keys_sha3, "out_of_order": out_of_order}
    return ledger.append("mode_confirmed", data, actor)


def override(ledger, signer, reason, actor):
    """Record an `external_verifiers = "unknown"` override for `signer`, with the operator's reason."""
    _signer(ledger.fleet, signer)
    if not isinstance(reason, str) or not reason.strip():
        raise ValueError("an override needs a non-empty reason")
    return ledger.append("override", {"signer": signer, "what": "external-verifiers", "reason": reason.strip()}, actor)


def edge_accept(ledger, verifier, signer, actor):
    return _edge(ledger, "edge_confirmed", verifier, signer, actor)


def edge_reject(ledger, verifier, signer, actor):
    return _edge(ledger, "edge_rejected", verifier, signer, actor)


def _edge(ledger, kind, verifier, signer, actor):
    # A verifier outside the manifest is allowed: rejecting such a suggested edge is how it stops blocking its signer.
    _signer(ledger.fleet, signer)
    if not isinstance(verifier, str) or not verifier:
        raise ValueError("verifier must be a non-empty string")
    return ledger.append(kind, {"verifier": verifier, "signer": signer}, actor)


def _signer(fleet, sid):
    svc = fleet.services.get(sid)
    if svc is None or "signer" not in svc.roles:
        raise ValueError(f"{sid!r} is not a signer in the manifest")


# ---------------------------------------------------------------- execute

def execute(fleet, ledger, forge, actions, *, port, workdir, dry_run: bool = True, max_repos: int | None = None,
            actor, sandbox=None, budgets=None, orchestrator_options: dict | None = None):
    """Perform `actions` in order; one result dict per action (service, kind, target_mode, plus the outcome).

    port: a model port, or a factory `service id -> port` (called once per code action that runs, never in a dry run).
    sandbox: a SandboxRunner (default: docker). budgets: orchestrator Budgets (default: Budgets()).
    orchestrator_options: extra Orchestrator keyword arguments (allow_unsandboxed, deps options, scope, ...).
    max_repos: code actions that may reach the model in this run (default: the manifest's max_repos_per_run).
    """
    from ..remediate.orchestrator import Budgets
    ledger.verify()
    run = _Run(fleet, ledger, forge, port, os.path.abspath(workdir), actor, sandbox, budgets or Budgets(),
               dict(orchestrator_options or {}))
    cap = max_repos if max_repos is not None else fleet.defaults.get("max_repos_per_run", 5)
    results = []
    for a in actions:
        res = {"service": a.service, "kind": a.kind, "target_mode": a.target_mode}
        if dry_run:
            res["dry_run"] = True
        if a.kind == "violation":
            res["violation"] = list(a.blocked_by)
        elif a.blocked_by:
            res["blocked"] = list(a.blocked_by)
        else:
            try:
                if a.kind == "code":
                    res.update(run.code(a.service, dry_run, cap))
                elif a.kind == "mode":
                    res.update(run.mode(a.service, a.target_mode, dry_run))
                elif a.kind == "peer_keys":
                    res.update(run.peer_keys(a.service, dry_run))
                else:
                    res["error"] = f"unknown action kind {a.kind!r}"
            except ForgeConflict as err:
                res["conflict"] = str(err)
            except (ForgeError, CheckoutError, OSError, ValueError) as err:
                res["error"] = f"{type(err).__name__}: {err}"
        results.append(res)
    return results


class _Run:
    def __init__(self, fleet, ledger, forge, port, workdir, actor, sandbox, budgets, options):
        self.fleet, self.ledger, self.forge, self.port = fleet, ledger, forge, port
        self.workdir, self.actor, self.sandbox, self.budgets, self.options = workdir, actor, sandbox, budgets, options
        self.model_runs = 0

    # -- shared

    def _state(self):
        return state_from_ledger(self.ledger.entries(), self.fleet)

    def _recorded(self, branch):
        """The latest pr_opened data recorded for `branch` (branch names carry the service id), or None."""
        found = None
        for e in self.ledger.entries():
            if e["kind"] == "pr_opened" and (e.get("data") or {}).get("branch") == branch:
                found = e["data"]
        return found

    def _record(self, svc, kind, url, branch, head, mode=None):
        data = {"service": svc.id, "kind": kind, "url": url, "branch": branch}
        if mode is not None:
            data["mode"] = mode
        if head:
            data["head_sha"] = head
        self.ledger.append("pr_opened", data, self.actor)

    def _push_and_open(self, svc, co, kind, branch, paths, message, title, body, mode=None):
        """Lease-push `paths`, then find or create the PR and record it. Returns the result fields."""
        prev = self._recorded(branch)
        head = self.forge.push_branch(co.path, branch, message, paths, (prev or {}).get("head_sha"))
        found = self.forge.find_pr(svc.repo, branch)
        url = found["url"] if found else self.forge.create_pr(svc.repo, branch, co.base, title, body)
        self._record(svc, kind, url, branch, head, mode)
        return {"pr": url, "branch": branch, "head_sha": head}

    def _checkout(self, svc):
        return _Checkout(svc, os.path.join(self.workdir, svc.id))

    def _port(self, sid):
        p = self.port
        if callable(p) and not hasattr(p, "propose_patch"):
            return p(sid)
        return p

    # -- code

    def code(self, sid, dry_run, cap):
        svc = self.fleet.services[sid]
        branch = f"aegis/{sid}/pqc-staged"
        out = {"repo": svc.repo, "branch": branch}
        co = self._checkout(svc)
        hold = self._state().holds.get(sid)
        if hold and hold.get("head") and hold["head"] == co.head:
            return {**out, "skipped": "repo unchanged since hold"}
        if not dry_run:
            found = self.forge.find_pr(svc.repo, branch)
            if found:  # an open PR the ledger does not know (the planner emits code only without an open one)
                head = co.remote_sha(branch)
                self._record(svc, "code", found["url"], branch, head)
                return {**out, "pr": found["url"], "head_sha": head, "existing": True}
        if self.model_runs >= cap:
            return {**out, "deferred": f"max_repos cap ({cap}) reached for this run"}
        self.model_runs += 1
        src = co.subdir(svc.path)
        if dry_run:
            n = _eligible_items(src, self.options.get("scope"))
            per_item = self.budgets.patch_attempts + self.budgets.test_attempts + 1
            return {**out, "eligible_items": n, "estimated_model_calls": n * per_item}
        return {**out, **self._remediate(svc, co, src, branch)}

    def _remediate(self, svc, co, src, branch):
        from ..remediate.orchestrator import Orchestrator
        from ..sandbox import SandboxRunner
        run_dir = os.path.join(self.workdir, "runs", svc.id)
        if os.path.exists(run_dir):
            shutil.rmtree(run_dir)
        opts = {"rollout": "staged", **self.options}
        o = Orchestrator(self._port(svc.id), self.sandbox or SandboxRunner(backend="docker"), self.budgets, **opts)
        rec = o.run(src, run_dir)
        items = rec["items"]
        ship = [it for it in items if it["verdict"] == "SHIP"]
        held = [f"{it['id']} ({it['directory'] or '.'}): {it['verdict']}" for it in items if it["verdict"] != "SHIP"]
        if not items:
            held = ["no work items found"]
        # a self-verifying signer is a verifier of itself (section 3): an unpatched verify path holds it too
        verifies = "verifier" in svc.roles or svc.self_verifies
        if not ship or (verifies and held):
            self.ledger.append("hold", {"service": svc.id, "reasons": held, "head": co.head}, self.actor)
            return {"hold": held}
        tree = os.path.join(run_dir, "tree")
        rels = _changed_files(src, tree)
        for it in ship:
            rels.add(f".aegis/attestations/{it['id']}.json")
            if it.get("rollout_helper"):
                rels.add(it["rollout_helper"])
        paths = []
        for rel in sorted(rels):
            if not os.path.isfile(os.path.join(tree, rel)):
                raise CheckoutError(f"shipped file missing from the run tree: {rel}")
            paths.append(co.safe_rel(os.path.join(svc.path, rel)))
        for rel, path in zip(sorted(rels), paths):
            dst = os.path.join(co.path, path)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(os.path.join(tree, rel), dst)
        body = _code_body(svc, ship, held)
        res = self._push_and_open(svc, co, "code", branch, paths, f"aegis: staged PQC hybrid signatures for {svc.id}",
                                  f"Aegis PQC: staged hybrid signatures ({svc.id})", body)
        res["shipped"] = [it["id"] for it in ship]
        if held:
            res["held_items"] = held
        return res

    # -- mode

    def mode(self, sid, mode, dry_run):
        svc = self.fleet.services[sid]
        branch = f"aegis/{sid}/pqc-mode-{mode}"
        checklist = (f"set {MODE_VAR}={mode} for {sid} and deploy it, then run `aegis fleet confirm {sid} {mode}`")
        if not svc.mode_config:
            return {"would": "checklist"} if dry_run else {"checklist": checklist}
        if dry_run:
            return {"would": "pr", "repo": svc.repo, "branch": branch}
        co = self._checkout(svc)
        rel = co.safe_rel(svc.mode_config["file"])
        full = os.path.join(co.path, rel)
        if not config_edit.set_key(full, svc.mode_config["key"], mode, root=co.path):
            return {"checklist": f"{checklist} (could not edit {svc.mode_config['key']} in {rel} safely)"}
        with open(full, "rb") as f:
            content = f.read()
        title = f"Aegis PQC: set {sid} to {mode}"
        body = (f"Sets `{svc.mode_config['key']}` in `{rel}` to `{mode}`.\n\nMerging does not record the change: after "
                f"it is deployed, run `aegis fleet confirm {sid} {mode}`.")
        return self._config_pr(svc, co, "mode", branch, rel, content, title, body, mode)

    # -- peer keys

    def peer_keys(self, sid, dry_run):
        svc = self.fleet.services[sid]
        mapping = keys.peer_keys(self.fleet, self._state(), sid)
        content = canonical_json(mapping)
        sha = hashlib.sha3_256(content).hexdigest()
        if not svc.peer_keys_config:
            path = os.path.join(self.workdir, "peer-keys", f"{sid}.json")
            if dry_run:
                return {"would": "file", "path": path, "peer_keys_sha3": sha}
            os.makedirs(os.path.dirname(path), exist_ok=True)
            return {"written": path, "peer_keys_sha3": keys.write_peer_keys(path, mapping)}
        branch = f"aegis/{sid}/pqc-peer-keys"
        if dry_run:
            return {"would": "pr", "repo": svc.repo, "branch": branch, "peer_keys_sha3": sha}
        co = self._checkout(svc)
        rel = co.safe_rel(svc.peer_keys_config["file"])
        full = os.path.join(co.path, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        written = keys.write_peer_keys(full, mapping)
        title = f"Aegis PQC: peer keys for {sid}"
        body = (f"Writes the `AEGIS_PQC_PEER_KEYS` file `{rel}` ({len(mapping)} key(s)), SHA3-256 `{written}`.\n\n"
                f"After it is deployed, run `aegis fleet confirm {sid} <mode> --peer-keys {written}`.")
        res = self._config_pr(svc, co, "peer_keys", branch, rel, content, title, body)
        res["peer_keys_sha3"] = written
        return res

    def _config_pr(self, svc, co, kind, branch, rel, content, title, body, mode=None):
        """One-file config PR. Nothing to change on the default branch: no PR. The remote branch already carrying
        this content: no push (the found or created PR is recorded only if the ledger lacks it)."""
        if not co.changed(rel):
            return {"unchanged": f"{rel} on {co.base} already has this content; nothing to open"}
        remote = co.remote_sha(branch)
        if remote and co.remote_file(branch, rel) == content:
            found = self.forge.find_pr(svc.repo, branch)
            url = found["url"] if found else self.forge.create_pr(svc.repo, branch, co.base, title, body)
            prev = self._recorded(branch)
            if not (found and prev and prev.get("url") == url and prev.get("head_sha") == remote):
                self._record(svc, kind, url, branch, remote, mode)
            return {"pr": url, "branch": branch, "head_sha": remote}
        return self._push_and_open(svc, co, kind, branch, [rel], f"aegis: {title[len('Aegis PQC: '):]}", title, body,
                                   mode)


# ---------------------------------------------------------------- checkout

class _Checkout:
    """A clone of `svc.repo` at `path`, fetched and reset to the origin default branch (untracked files removed)."""

    def __init__(self, svc, path):
        self.path = path
        if os.path.isdir(os.path.join(path, ".git")):
            url = self._git("config", "--get", "remote.origin.url").strip()
            if url != svc.repo:
                raise CheckoutError(f"{path} is a clone of {url!r}, not {svc.repo!r}")
            self._git("fetch", "--prune", "origin")
        elif os.path.exists(path):
            raise CheckoutError(f"{path} exists and is not a git checkout")
        else:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            _run(["git", *_GIT_SAFE, "clone", "--quiet", "--", svc.repo, path])
        try:
            ref = self._git("symbolic-ref", "--short", "refs/remotes/origin/HEAD").strip()
            self.base = ref.split("/", 1)[1] if ref.startswith("origin/") else "main"
        except ForgeError:
            self.base = "main"
        self._git("checkout", "--quiet", "-f", "-B", self.base, f"origin/{self.base}")
        self._git("clean", "-ffdxq")
        self.head = self._git("rev-parse", "HEAD").strip()

    def _git(self, *args):
        return _run(["git", "-C", self.path, *_GIT_SAFE, *args])

    def safe_rel(self, rel):
        """Normalise a repository-relative path; refuse absolute paths, `..`, and symlinks on the way."""
        if not isinstance(rel, str) or not rel or os.path.isabs(rel) or "\0" in rel:
            raise ValueError(f"bad repository path: {rel!r}")
        parts = [p for p in rel.replace("\\", "/").split("/") if p not in ("", ".")]
        if not parts or ".." in parts or parts[0] == ".git":
            raise ValueError(f"bad repository path: {rel!r}")
        cur = self.path
        for p in parts:
            cur = os.path.join(cur, p)
            if os.path.islink(cur):
                raise ValueError(f"symlink in repository path refused: {rel!r}")
        return "/".join(parts)

    def subdir(self, rel):
        return self.path if rel in ("", ".") else os.path.join(self.path, self.safe_rel(rel))

    def remote_sha(self, branch):
        try:
            return self._git("rev-parse", "--verify", "--quiet", f"refs/remotes/origin/{branch}").strip() or None
        except ForgeError:
            return None

    def remote_file(self, branch, rel):
        try:
            return _run_bytes(["git", "-C", self.path, *_GIT_SAFE, "show", f"refs/remotes/origin/{branch}:{rel}"])
        except ForgeError:
            return None

    def changed(self, rel):
        return bool(self._git("status", "--porcelain", "--", rel).strip())


def _run_bytes(argv):
    p = subprocess.run(argv, shell=False, check=False, capture_output=True, timeout=120)
    if p.returncode != 0:
        raise ForgeError(f"{argv[0]} failed ({p.returncode})")
    return p.stdout


# ---------------------------------------------------------------- helpers

def _files(root):
    out = {}
    top_mcp = os.path.join(root, ".aegis", "mcp")
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in _JUNK_DIRS and os.path.join(dp, d) != top_mcp]
        for f in fns:
            if not f.endswith(".pyc"):
                full = os.path.join(dp, f)
                out[os.path.relpath(full, root).replace(os.sep, "/")] = full
    return out


def _same(a, b):
    with open(a, "rb") as fa, open(b, "rb") as fb:
        return fa.read() == fb.read()


def _changed_files(pristine, shipped):
    """Files the orchestrator added or changed (relative to the service path). A deletion is refused."""
    before, after = _files(pristine), _files(shipped)
    gone = sorted(set(before) - set(after))
    if gone:
        raise CheckoutError(f"shipped tree deletes files, which fleet pull requests do not support: {gone[:5]}")
    return {rel for rel, p in after.items() if rel not in before or not _same(before[rel], p)}


def _eligible_items(src, scope=None):
    """Planned work items that pass eligibility under the staged rollout (the dry-run estimate)."""
    from .. import scope as scopes
    from ..remediate import eligibility as elig
    from ..remediate.workitems import plan as plan_items
    from ..scanner import scan_path
    sc = scope or scopes.load()
    inv = scan_path(src)
    planned, _ = plan_items(inv)
    return sum(1 for w in planned
               if elig.check(w, inv, sc, False, sc.strategy(w.policy.id, w.language, "staged"))["eligible"])


def _code_body(svc, ship, held):
    parts = [(f"Aegis PQC staged rollout for `{svc.id}`: {len(ship)} work item(s). Each item's signed attestation "
              "bundle is committed under `.aegis/attestations/`.")]
    for it in ship:
        summary = (it.get("pr") or {}).get("summary") or ""
        parts.append(f"### {it['id']} (`{it['directory'] or '.'}`)\n\n{summary}".rstrip())
    if held:
        parts.append("### Held work items (not in this pull request)\n\n" + "\n".join(f"- {h}" for h in held))
    return "\n\n".join(parts) + "\n"
