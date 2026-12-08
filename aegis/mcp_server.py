"""`aegis mcp`: Aegis-PQC as a Model Context Protocol server (stdio).

An external coding agent (Claude Code, Cursor, Codex, ...) is the reasoning and code-editing layer: it reads the
inventory and plan, writes the hybrid-PQC patch and the differential tests for one work item, and submits them.
Aegis stays the verifier and signer, exactly as when it drives a model itself (`aegis remediate`):

- the same guarded patch applier (allowed paths, protected findings, manifest rules, pilot scope);
- the repository's existing tests and the agent's tests in the `--network none` Docker sandbox;
- the patch-derived mutation gate (every mutant must be killed);
- an ML-DSA-65-signed bundle, SHIP only when the gate passes.

The agent is an untrusted generator. No tool argument can weaken the pipeline: there is no flag to skip the gate,
enable network in the sandbox, override or swap the scope, mark mutants equivalent, or verify without a pinned key.
Every path argument must resolve inside the workspace. Patch attempts are budgeted per work item across calls, in a
state file outside the workspace. The submitted patch and tests are recorded as signed inference provenance
(provider `mcp-agent`, self-reported agent name, prompt and response hashes), so reviewers can see who wrote them.

stdout carries only MCP JSON-RPC framing; all logging goes to stderr."""
from __future__ import annotations

import hashlib
import json
import logging
import os
import sys

from . import __version__
from .inference.port import BasePort, ModelDescriptor, PortError, RawCompletion

log = logging.getLogger("aegis.mcp")
STATE_FILE = "mcp-budgets.json"
FLEET_LIST_CAP = 100  # entries per list in a fleet tool result; more sets "truncated"


# ------------------------------------------------------------------ workspace guard

# (reason that opens the verdict, kind, what to do). First match wins, so more specific reasons come first.
HOLD_KINDS = (
    ("precondition failed", "precondition", "The work item fails a policy precondition (no anchor finding, low "
     "confidence, unsupported construct). Not fixable by a patch: inventory only."),
    ("not eligible", "precondition", "The work item fails a policy precondition (no anchor finding, low "
     "confidence, unsupported construct). Not fixable by a patch: inventory only."),
    ("out of pilot scope", "scope", "The policy, language or path is outside the pilot scope. An operator must "
     "decide; the MCP server never overrides scope."),
    ("existing tests fail", "baseline", "The repository's own tests fail (or there are none) before any change. "
     "Fix the test suite first."),
    ("uncommitted changes", "workspace", "The repository has uncommitted changes, which must not become the "
     "baseline. Commit or discard them, then retry; no attempt was used."),
    ("could not check the git working tree", "workspace", "The git working tree could not be checked, so the "
     "baseline is unknown. Fix the checkout (is it a git repository?), then retry; no attempt was used."),
    ("signer unavailable", "signing", "No usable bundle signer in the MCP server's environment; nothing "
     "ran and no attempt was used. The reason names the fix (key, pqcrypto, KMS); an operator must apply it."),
    ("bundle unsigned", "signing", "The bundle could not be signed; the reason names the fix (key, pqcrypto, KMS)."),
    ("unsigned", "signing", "The bundle could not be signed; the reason names the fix (key, pqcrypto, KMS)."),
    ("context too large", "context", "The work item's files exceed the model context budget. A patch cannot fix "
     "this: split the item (fewer files) or raise the context limit."),
    ("rollout shape", "patch", "The patch breaks the staged-rollout contract: PQC calls must sit inside the "
     "callables passed to the rollout helper. The reason names each site; revise the patch."),
    ("wire contract", "patch", "The patch put the PQC signature in a new side-channel field or header; the existing "
     "field must carry the hybrid encoding. Revise the patch, or decline if that wire format is externally fixed."),
    ("post-patch re-scan", "patch", "Classical sign or verify paths in the item's files have no PQC companion after "
     "the patch. The reason names each site: cover them, or keep them out with a suppression (a human decision)."),
    ("awaiting_answer", "retry", "The patch or tests failed a check; the feedback says which. Revise and "
     "resubmit."),
    ("budget", "budget", "All attempts for this work item are used. An operator can reset with "
     "`aegis mcp --reset-budgets`."),
    ("no mutants", "gate", "No mutant could be generated for this patch, so the mutation gate cannot judge it. "
     "A human must review the change."),
    ("mutation", "gate", "A patch-derived mutant survived: the tests do not detect that change. Strengthen the "
     "tests (tamper and classical-only rejection) or the patch."),
    ("dependency", "dependencies", "A dependency could not be resolved or is not allowlisted."),
    ("refusal", "refusal", "The submission declined the migration; the work item needs a human decision."),
    ("invalid_output", "model", "The model's reply was not valid JSON for its schema. Retry, or use a model (or "
     "--tool-mode json) that follows the schema."),
    ("max_tokens", "model", "The model's reply hit its output limit before it finished. Retry with a smaller item "
     "or a larger output limit."),
    ("provider_error", "model", "The model endpoint returned an error (credentials, credit, rate limit, network). "
     "Fix the endpoint and retry; nothing was applied."),
    ("unsupported", "model", "The model or endpoint does not support a feature this step needs. Use a provider "
     "that does."),
    ("replay_divergence", "replay", "A replayed transcript or answer book no longer matches what the engine asks. "
     "Record it again on this engine version."),
    ("internal", "internal", "An internal error stopped the run and nothing was applied. Report it with the run "
     "record."),
)

class WorkspaceError(ValueError):
    pass


class Workspace:
    def __init__(self, root: str):
        self.root = os.path.realpath(root)
        if not os.path.isdir(self.root):
            raise WorkspaceError(f"workspace {root!r} is not a directory")

    def resolve(self, path: str = ".", must_exist: bool = True) -> str:
        """A path argument, resolved (symlinks included) and required to stay inside the workspace."""
        if not isinstance(path, str) or "\x00" in path:
            raise WorkspaceError("invalid path")
        full = os.path.realpath(os.path.join(self.root, path))
        if os.path.commonpath([full, self.root]) != self.root:
            raise WorkspaceError(f"path {path!r} is outside the workspace")
        if must_exist and not os.path.exists(full):
            raise WorkspaceError(f"path {path!r} does not exist")
        return full

    def rel(self, full: str) -> str:
        return os.path.relpath(full, self.root)


# ------------------------------------------------------------------ budget (outside the workspace)
class Budget:
    def __init__(self, max_attempts: int):
        self.max = max_attempts
        from .keystore import home
        self.path = os.path.join(home(), STATE_FILE)

    def _load(self) -> dict:
        try:
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
            return d if isinstance(d, dict) else {}
        except (OSError, ValueError):
            return {}

    @staticmethod
    def key(repo: str, work_item: str) -> str:
        return hashlib.sha3_256(f"{os.path.realpath(repo)}|{work_item}".encode()).hexdigest()[:32]

    @staticmethod
    def fleet_key(repo: str, service: str) -> str:
        """A fleet service's model-run counter. The repo is a URL or path as written in the manifest (no realpath:
        a git URL is not a local path)."""
        return hashlib.sha3_256(f"fleet|{repo}|{service}".encode()).hexdigest()[:32]

    def used(self, repo: str, work_item: str) -> int:
        return self.used_key(self.key(repo, work_item))

    def consume(self, repo: str, work_item: str) -> int:
        return self.consume_key(self.key(repo, work_item))

    def refund(self, repo: str, work_item: str) -> None:
        self.refund_key(self.key(repo, work_item))

    def used_key(self, k: str) -> int:
        return int(self._load().get(k, 0))

    def consume_key(self, k: str) -> int:
        d = self._load()
        d[k] = int(d.get(k, 0)) + 1
        self._save(d)
        return d[k]

    def refund_key(self, k: str) -> None:
        d = self._load()
        if d.get(k, 0) > 0:
            d[k] -= 1
            self._save(d)

    def _save(self, d: dict) -> None:
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        tmp = self.path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(d, f)
        os.replace(tmp, self.path)

    def reset(self) -> None:
        try:
            os.remove(self.path)
        except FileNotFoundError:
            pass


# ------------------------------------------------------------------ the agent as an inference port
class AgentPort(BasePort):
    """Serves the agent's submission to the unchanged orchestrator: the patch for propose_patch, the tests for
    propose_tests, the PR text for describe_change. When the orchestrator asks again (a retry), the deterministic
    feedback it would have sent a model is captured and the call HOLDs as `awaiting_answer`, so the agent gets the
    feedback and resubmits through the tool (one real attempt per call)."""

    def __init__(self, agent: str, patch: dict, tests: dict, pr: dict):
        self.agent = agent
        self.answers = {"propose_patch": [patch], "propose_tests": [tests], "describe_change": [pr]}
        self.feedback: dict[str, str] = {}

    def describe(self) -> ModelDescriptor:
        return ModelDescriptor(provider="mcp-agent", model_requested=self.agent,
                               adapter_version=f"mcp-agent-{self.ADAPTER_VERSION}")

    def _capture(self, op, req):
        if not self.answers[op]:
            self.feedback[op] = getattr(req, "feedback", "") or ""
            raise PortError("awaiting_answer", f"revise the {op.split('_', 1)[1]} and resubmit with aegis_qualify_patch")

    def propose_patch(self, req):
        self._capture("propose_patch", req)
        return super().propose_patch(req)

    def propose_tests(self, req):
        self._capture("propose_tests", req)
        return super().propose_tests(req)

    def describe_change(self, req):
        self._capture("describe_change", req)
        return super().describe_change(req)

    def _complete(self, op, system, user, schema_id, schema, effort) -> RawCompletion:
        return RawCompletion(text=json.dumps(self.answers[op].pop(0)), model_answered=self.agent, stop="complete",
                             usage={})


def _touches(diff: str) -> list[str]:
    out = []
    for line in diff.splitlines():
        if line.startswith("+++ ") and not line.startswith("+++ /dev/null"):
            p = line[4:].strip().split("\t")[0]
            out.append(p[2:] if p.startswith("b/") else p)
    return sorted(set(out))


# ------------------------------------------------------------------ tool implementations (plain functions, testable)
class AegisTools:
    def __init__(self, workspace: str, sandbox: str = "docker", image: str | None = None, max_attempts: int = 4,
                 allow_unsandboxed: bool = False, rollout: str | None = None, fleet_execute: bool = False,
                 manifest: str = "aegis-fleet.toml", fleet_dir: str = ".aegis-fleet", provider: dict | None = None):
        """rollout: server configuration ("staged" or "cutover"); None takes the scope's value. Tools never accept
        it as an argument. fleet_execute, manifest, fleet_dir and provider (model port options) are server
        configuration too: the fleet tools take no arguments."""
        from .scope import ROLLOUTS
        if rollout is not None and rollout not in ROLLOUTS:
            raise ValueError(f"rollout must be one of {list(ROLLOUTS)}")
        self.rollout = rollout
        self.ws = Workspace(workspace)
        self.sandbox_backend, self.image = sandbox, image
        self.allow_unsandboxed = allow_unsandboxed
        self.budget = Budget(max_attempts)
        self.out_root = os.path.join(self.ws.root, ".aegis", "mcp")
        self.fleet_execute = bool(fleet_execute)
        self.manifest_path = self.ws.resolve(manifest, must_exist=False)  # absolute, .. and symlink escapes refused
        self.fleet_dir = self.ws.resolve(fleet_dir, must_exist=False)
        self.provider = dict(provider or {})

    # -- discovery
    def scan(self, path: str = ".", limit: int = 50) -> dict:
        from .findings import ranked
        from .planner import plan
        from .sarif import to_sarif
        from .scanner import scan_path
        repo = self.ws.resolve(path)
        inv = scan_path(repo)
        out = os.path.join(self.out_root, "scan")
        os.makedirs(out, exist_ok=True)
        with open(os.path.join(out, "inventory.json"), "w") as f:
            json.dump(inv, f, indent=2)
        with open(os.path.join(out, "aegis.sarif"), "w") as f:
            json.dump(to_sarif(inv), f, indent=2)
        rk = ranked(inv["findings"])
        keep = ("id", "rule", "file", "line", "algorithm", "confidence", "context_flags", "harvest_now_decrypt_later",
                "trust_now_forge_later", "replacement")
        return {"path": self.ws.rel(repo), "finding_count": inv["finding_count"], "confirmed": inv["confirmed_count"],
                "hndl_exposures": inv["hndl_exposures"], "tnfl_exposures": inv.get("tnfl_exposures", 0),
                "by_algorithm": inv["by_algorithm"], "plan_steps": len(plan(inv)["steps"]),
                "ranked_findings": [{k: f.get(k) for k in keep} for f in rk[:max(1, min(int(limit), 500))]],
                "ranked_total": len(rk), "inventory": self.ws.rel(os.path.join(out, "inventory.json")),
                "sarif": self.ws.rel(os.path.join(out, "aegis.sarif"))}

    def plan(self, path: str = ".") -> dict:
        from .remediate import eligibility as elig
        from .remediate.workitems import plan as plan_items
        from .scanner import scan_path
        from .scope import load as load_scope
        repo = self.ws.resolve(path)
        inv = scan_path(repo)
        scope = load_scope()
        items, unplanned = plan_items(inv)
        rows = []
        for w in items:
            e = elig.check(w, inv, scope, False, scope.strategy(w.policy.id, w.language, self.rollout))
            rows.append({"work_item": w.id, "policy": w.policy.id, "language": w.language,
                         "directory": w.directory or ".", "files": list(w.files), "findings": list(w.findings),
                         "eligible": e["eligible"], "verdict": e["verdict"] or "ELIGIBLE",
                         "attempts_used": self.budget.used(repo, w.id), "attempts_max": self.budget.max})
        reasons: dict[str, int] = {}
        for u in unplanned:
            r = u["reason"].split(":")[0][:80]
            reasons[r] = reasons.get(r, 0) + 1
        return {"path": self.ws.rel(repo), "scope": scope.ref(), "work_items": rows, "unplanned_by_reason": reasons}

    def context(self, path: str, work_item: str) -> dict:
        from .inference.schemas import SCHEMAS
        from .remediate.context import ContextTooLarge, build_context
        from .remediate.workitems import ALLOWED_DEPS
        repo = self.ws.resolve(path)
        w = self._work_item(repo, work_item)
        try:
            files = build_context(repo, w)
        except ContextTooLarge as e:
            return {"work_item": work_item, "error": f"context too large: {e}"}
        ex_path, ex_src = w.policy.examples[w.language]
        return {"work_item": w.id, "policy": w.policy.id, "language": w.language, "task": w.policy.task,
                "allowed_paths": list(w.allowed_paths), "allowed_dependencies": list(ALLOWED_DEPS.get(w.language, ())),
                "files": [{"path": f.path, "content": f.content} for f in files],
                "example": {"path": ex_path, "content": ex_src},
                "patch_schema": SCHEMAS["propose_patch"][1], "tests_schema": SCHEMAS["propose_tests"][1],
                "requirements": ["Return a unified diff (a/ and b/ prefixes, exact context) against these files.",
                                 "Keep every public name, signature and return type.",
                                 "Both the classical and the PQC check must pass; a classical-only signature or "
                                 "secret must be rejected, so downgrade mutants are killed.",
                                 "Tests must pass on the migrated code, fail on the original, and kill every "
                                 "patch-derived mutant (equivalence, tamper rejection, classical rejection)."],
                "attempts_used": self.budget.used(repo, w.id), "attempts_max": self.budget.max,
                **self._rollout_context(repo, w)}

    def _rollout_context(self, repo: str, w) -> dict:
        """Staged items only: the rollout information and staged instructions the orchestrator gives a model
        (PatchRequest.rollout and the staged system prompts). Cutover items get nothing extra."""
        from types import SimpleNamespace
        from . import rollout_helper
        from .inference.port import SYSTEM_PROMPTS_STAGED, system_prompt
        from .remediate.orchestrator import _helper_dir, _import_line
        from .scanner import scan_path
        from .scope import load as load_scope
        if load_scope().strategy(w.policy.id, w.language, self.rollout) != "staged":
            return {}
        helper = os.path.join(_helper_dir(scan_path(repo), w), rollout_helper.FILENAME).replace("\\", "/")
        helper = helper.lstrip("/")
        info = {"strategy": "staged", "helper_path": helper, "import_line": _import_line(repo, helper)}
        req = SimpleNamespace(rollout=info)
        return {"rollout": info,
                "instructions": {op: system_prompt(op, req) for op in SYSTEM_PROMPTS_STAGED}}

    # -- qualification and signing
    def qualify_patch(self, path: str, work_item: str, diff: str, test_files: list, rationale: str,
                      new_dependencies: list | None = None, key_material_changes: list | None = None,
                      api_preserved: bool = True, covers: dict | None = None, pr_title: str = "",
                      pr_summary: str = "", agent: str = "unknown-agent") -> dict:
        from .remediate.orchestrator import Budgets, Orchestrator
        repo = self.ws.resolve(path)
        w = self._work_item(repo, work_item)
        pre = self._preflight(repo, w)
        if pre:
            return {"work_item": w.id, "verdict": pre, "attempt": None, "detail": "no attempt was used"}
        if self.budget.used(repo, w.id) >= self.budget.max:
            return {"work_item": w.id, "verdict": "HOLD - budget",
                    "detail": f"{self.budget.max} attempts used for this work item; an operator can reset budgets "
                              "with `aegis mcp --reset-budgets`"}
        attempt = self.budget.consume(repo, w.id)
        files = [{"path": str(f.get("path", "")), "content": str(f.get("content", ""))}
                 for f in (test_files or []) if isinstance(f, dict)]
        patch = {"work_item": w.id, "diff": diff, "touches": _touches(diff),
                 "new_dependencies": list(new_dependencies or []),
                 "key_material_changes": list(key_material_changes or []), "api_preserved": bool(api_preserved),
                 "rationale": str(rationale)[:2000]}
        tests = {"work_item": w.id, "files": files,
                 "covers": covers or {"equivalence": True, "tamper_rejection": True, "classical_rejection": True},
                 "rationale": str(rationale)[:2000]}
        pr = {"title": (pr_title or f"Migrate {w.policy.id} in {w.directory or '.'} to hybrid PQC")[:120],
              "summary": pr_summary or str(rationale)[:2000], "risk_notes": [], "touched_files": patch["touches"],
              "new_dependencies": patch["new_dependencies"]}
        port = AgentPort(str(agent)[:100] or "unknown-agent", patch, tests, pr)
        out = os.path.join(self.out_root, "runs", f"{w.id}-{attempt:02d}")
        o = Orchestrator(port, self._runner(),
                         Budgets(patch_attempts=2, test_attempts=2), allow_unsandboxed=self.allow_unsandboxed,
                         rollout=self.rollout)
        rec = o.run(repo, out, only={w.id})
        it = next(i for i in rec["items"] if i["id"] == w.id)
        verdict = it["verdict"] or it["state"]
        states = [t.get("state") for t in it.get("transitions", [])]
        if "PATCH_PROPOSED" not in states:  # preflight/infrastructure HOLD (baseline tests, deps, sandbox): no attempt
            self.budget.refund(repo, w.id)
            attempt -= 1
        res = {"work_item": w.id, "verdict": verdict, "shipped": verdict == "SHIP", "attempt": attempt,
               "attempts_max": self.budget.max, "run_record": self.ws.rel(os.path.join(out, "remediation-run.json")),
               "states": states}
        fb = port.feedback.get("propose_patch") or port.feedback.get("propose_tests")
        if fb:
            res["feedback"] = fb[:6000]
            res["next"] = "revise and call aegis_qualify_patch again"
        gate = it.get("gate") or {}
        if gate:
            res["mutation_gate"] = {k: gate.get(k) for k in ("passed", "killed", "total_mutants") if k in gate}
            res["survivors"] = it.get("survivors", [])
        att = os.path.join(out, "tree", ".aegis", "attestations", f"{w.id}.json")
        if os.path.exists(att):
            res["attestation"] = self.ws.rel(att)
            res["signer"] = ((it.get("bundle") or {}).get("signature") or {}).get("key_id")
        if not rec.get("baseline_tests_pass", True) and "feedback" not in res:
            res["detail"] = "the repository's existing tests fail (or none exist) before any change"
        return res

    def verify(self, record: str, trusted: list, max_baseline_failures: int = 0) -> dict:
        from .signing import verify_bundle
        if type(max_baseline_failures) is not int or max_baseline_failures < 0:
            return {"ok": False, "detail": "max_baseline_failures must be a non-negative integer"}
        p = self.ws.resolve(record)
        if not trusted:
            return {"ok": False, "detail": "pin at least one signer fingerprint (trusted=[...]); embedded keys are "
                                           "never trusted on their own"}
        try:
            with open(p, encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError) as e:
            return {"ok": False, "detail": f"cannot read record: {type(e).__name__}"}
        b = data.get("bundle", data) if isinstance(data, dict) else {}
        b = b if isinstance(b, dict) else {}
        ok, msg = verify_bundle(b, [str(t) for t in trusted], max_baseline_failures)
        checks = {"signature_and_pinned_signer": ok}
        if isinstance(data, dict) and isinstance(data.get("inventory"), dict) and isinstance(data.get("plan"), dict):
            # Recompute what the signature covers by hash from the evidence in the run record.
            import hashlib
            from .attest import canonical_json, leaves_for, merkle_root
            inv, pl = data["inventory"], data["plan"]
            inf = data.get("inference") if isinstance(data.get("inference"), list) else []
            try:
                checks["inventory_hash_matches"] = hashlib.sha3_256(canonical_json(inv)).hexdigest() == b.get("inventory_hash")
                checks["plan_hash_matches"] = hashlib.sha3_256(canonical_json(pl)).hexdigest() == b.get("plan_hash")
                leaves = leaves_for(inv, pl, inf if b.get("bundle_version") in ("1.1", "1.2", "1.3", "1.4") else ())
                checks["merkle_root_matches"] = merkle_root(leaves) == b.get("merkle_root")
            except (KeyError, TypeError, ValueError):
                checks["record_well_formed"] = False
        ok = all(v is True for v in checks.values())
        return {"ok": ok, "checks": checks, "detail": msg, "verdict": b.get("verdict"),
                "bundle_version": b.get("bundle_version"),
                "note": "signature, pinned signer, and inventory/plan/Merkle hashes recomputed from the record; a format "
                        "1.4 bundle also needs max_baseline_failures >= its tolerated baseline failures. Eligibility and "
                        "the other relying-party policy flags are checked by the standalone tools/aegis-verify.py "
                        "(attached to each release)."}

    def explain_hold(self, verdict: str) -> dict:
        """Classify a HOLD by the reason that opens it ("HOLD - <reason>: <detail>"), so words inside the detail
        never decide the kind. Free text without that shape falls back to the first known reason found anywhere."""
        v = (verdict or "").strip().lower()
        head = v[len("hold - "):] if v.startswith("hold - ") else v
        for match in (head.startswith, v.__contains__):
            for needle, kind, text in HOLD_KINDS:
                if match(needle):
                    return {"kind": kind, "explanation": text}
        return {"kind": "other", "explanation": "See docs/PILOT-RUNBOOK.md for HOLD reasons."}

    def _preflight(self, repo: str, w) -> str | None:
        """HOLD reasons that need no attempt: no usable bundle signer, ineligible item, or a dirty git working tree.
        The agent can edit the workspace, so uncommitted changes (for example weakened existing tests) must not become
        the baseline. A run that cannot be signed can never SHIP, so the signer is checked before the gate runs."""
        import subprocess
        from .signing import signer_ready
        hint = signer_ready()
        if hint:
            return f"HOLD - signer unavailable: {hint}"
        from .remediate import eligibility as elig
        from .scanner import scan_path
        from .scope import load as load_scope
        scope = load_scope()
        e = elig.check(w, scan_path(repo), scope, False, scope.strategy(w.policy.id, w.language, self.rollout))
        if not e["eligible"]:
            return e["verdict"]
        try:
            top = subprocess.run(["git", "-C", repo, "rev-parse", "--show-toplevel"], capture_output=True, text=True,
                                 timeout=30, check=False)
            if top.returncode == 0:
                st = subprocess.run(["git", "-C", repo, "status", "--porcelain", "--untracked-files=all", "--", ".",
                                     ":(exclude).aegis"], capture_output=True, text=True, timeout=60, check=False)
                if st.returncode != 0 or st.stdout.strip():
                    return ("HOLD - uncommitted changes in the repository; commit or stash them so the baseline is "
                            "the committed tree")
        except (OSError, subprocess.TimeoutExpired):
            return "HOLD - could not check the git working tree"
        return None

    # -- fleet planner (read and plan; execution only when the operator started the server with --fleet-execute).
    # Only writer-key ledger kinds are ever written here (actor "<user>/mcp"); operator kinds (confirm, edge
    # decisions, keys, overrides, trust updates) need the operator passphrase at a terminal and have no tool.
    def _fleet(self, fn):
        from .fleet import discover, executor, ledger as L, manifest
        from .fleet.forge import ForgeError
        try:
            fleet = manifest.load(self.manifest_path)
            led = L.Ledger(self.fleet_dir, fleet)
            led.verify()
            return fn(fleet, led)
        except L.LedgerError as e:
            return {"error": f"ledger verification failed: {e}", "error_kind": "ledger"}
        except manifest.ManifestError as e:
            return {"error": str(e), "error_kind": "manifest"}
        except (ForgeError, executor.CheckoutError, discover.DiscoverError, OSError, ValueError, SystemExit) as e:
            return {"error": str(e) or type(e).__name__, "error_kind": "fleet"}

    @staticmethod
    def _capped(items: list) -> tuple[dict, list]:
        return {"total": len(items), "truncated": len(items) > FLEET_LIST_CAP}, items[:FLEET_LIST_CAP]

    def fleet_status(self) -> dict:
        import time
        from .fleet import cli as fc, executor, ledger as L, planner, report
        from .fleet.forge import ForgeError
        from .fleet.state import state_from_ledger

        def run(fleet, led):
            try:
                refreshed = executor.refresh(led, fleet, fc._forge(), L.actor("mcp"))
            except (ForgeError, OSError) as err:
                refreshed = [{"url": "", "error": str(err)}]
            st = state_from_ledger(led.entries(), fleet)
            doc = report.status_doc(fleet, st, planner.plan(fleet, st, time.time()), refreshed)
            lists = ("violations", "blocked_pull_requests", "suggested_edges", "pull_requests")
            for k in lists:
                meta, doc[k] = self._capped(doc[k])
                doc[f"{k}_truncated"] = meta["truncated"]
            doc["truncated"] = any(doc[f"{k}_truncated"] for k in lists)
            return doc
        return self._fleet(run)

    def fleet_plan(self) -> dict:
        import time
        from .fleet import planner, report
        from .fleet.state import state_from_ledger

        def run(fleet, led):
            st = state_from_ledger(led.entries(), fleet)
            doc = report.plan_doc(fleet, st, planner.plan(fleet, st, time.time()))
            meta, doc["actions"] = self._capped(doc["actions"])
            doc["blocked_pull_requests_truncated"] = len(doc["blocked_pull_requests"]) > FLEET_LIST_CAP
            doc["blocked_pull_requests"] = doc["blocked_pull_requests"][:FLEET_LIST_CAP]
            return {**doc, **meta}
        return self._fleet(run)

    def fleet_discover(self) -> dict:
        from .fleet import discover, executor, ledger as L
        from .fleet.state import state_from_ledger

        def run(fleet, led):
            work = os.path.join(self.fleet_dir, "work")
            checkouts = {sid: executor.Checkout(svc, os.path.join(os.path.abspath(work), sid)).path
                         for sid, svc in fleet.services.items()}
            sugg = discover.suggest(fleet, checkouts, state_from_ledger(led.entries(), fleet))
            written = discover.record(led, sugg, L.actor("mcp"))  # edge_suggested only (a writer kind)
            meta, shown = self._capped(sugg)
            return {"suggestions": [{"verifier": s["verifier"], "signer": s["signer"],
                                     "evidence_count": len(s["evidence"])} for s in shown],
                    "recorded": len(written), **meta}
        return self._fleet(run)

    def fleet_next(self) -> dict:
        import time
        from types import SimpleNamespace
        from . import cli as aegis_cli
        from .fleet import cli as fc, executor, ledger as L, planner
        from .fleet.forge import ForgeError
        from .fleet.state import state_from_ledger
        from .remediate.orchestrator import Budgets
        from .sandbox import SandboxRunner

        def run(fleet, led):
            actor, dry = L.actor("mcp"), not self.fleet_execute
            forge = fc._forge()
            refreshed = executor.refresh(led, fleet, forge, actor)
            actions = planner.plan(fleet, state_from_ledger(led.entries(), fleet), time.time())
            d = fleet.defaults
            o = {"provider": "anthropic", "no_fallbacks": False, "base_url": None, "region": None, "project": None,
                 "model": None, "deps_cache": None, "index_url": None, "no_resolve_deps": False,
                 "require_locked_deps": False, "deps_max_resolve_gib": 2.0, "deps_cache_max_gib": 20.0,
                 "egress_host": []}
            o.update({k: d[k] for k in ("provider", "model", "base_url", "region", "project") if d.get(k)})
            o.update(self.provider)
            a = SimpleNamespace(**o)

            def port(sid):
                # cumulative across calls: one unit per code action that reaches the model, per repo and service
                k = self.budget.fleet_key(fleet.services[sid].repo, sid)
                if self.budget.used_key(k) >= self.budget.max:
                    raise executor.PortRefused(
                        f"MCP fleet budget: {self.budget.max} model runs used for {sid}; an operator can reset "
                        "budgets with `aegis mcp --reset-budgets`")
                self.budget.consume_key(k)
                try:
                    return aegis_cli._make_port(a)
                except BaseException:
                    self.budget.refund_key(k)
                    raise
            results = executor.execute(
                fleet, led, forge, actions, port=port,
                workdir=os.path.join(self.fleet_dir, "work"), dry_run=dry, actor=actor, sandbox=self._runner(),
                budgets=Budgets(patch_attempts=self.budget.max), orchestrator_options={
                    "allow_unsandboxed": self.allow_unsandboxed, **aegis_cli._deps_opts(a)})
            meta, shown = self._capped(results)
            return {"dry_run": dry, "pull_requests": refreshed[:FLEET_LIST_CAP],
                    "pull_requests_truncated": len(refreshed) > FLEET_LIST_CAP, "results": shown, **meta}
        return self._fleet(run)

    def _runner(self):
        from .sandbox import SandboxRunner
        kw = {"image": self.image} if self.image else {}  # else the engine's default sandbox image
        return SandboxRunner(backend=self.sandbox_backend, **kw)

    def _work_item(self, repo: str, work_item: str):
        from .remediate.workitems import plan as plan_items
        from .scanner import scan_path
        items, _ = plan_items(scan_path(repo))
        for w in items:
            if w.id == work_item:
                return w
        raise WorkspaceError(f"unknown work item {work_item!r} (call aegis_plan)")


# ------------------------------------------------------------------ MCP wiring
INSTRUCTIONS = ("Aegis-PQC finds quantum-vulnerable cryptography and verifies hybrid post-quantum migrations. Flow: "
                "aegis_scan -> aegis_plan -> aegis_context(work_item) -> write a unified diff and differential tests "
                "-> aegis_qualify_patch (sandboxed tests + patch-derived mutation gate; SHIP is signed with ML-DSA-65) "
                "-> aegis_verify with the signer's pinned fingerprint. Aegis is the verifier: it never accepts a patch "
                "the gate does not prove.")


def build_server(tools: AegisTools):
    try:
        from mcp.server.mcpserver import MCPServer
    except ImportError as e:  # SDK 1.x exposes FastMCP under another name; 2.x is required
        raise SystemExit("aegis mcp needs the MCP SDK 2.x: pip install 'aegis-pqc[mcp]'") from e
    srv = MCPServer("aegis-pqc", version=__version__, instructions=INSTRUCTIONS)

    def guarded(fn):
        def call(*a, **k):
            import contextlib
            try:
                with contextlib.redirect_stdout(sys.stderr):  # stdout is the JSON-RPC stream
                    return fn(*a, **k)
            except WorkspaceError as e:
                return {"error": str(e)}
        call.__name__, call.__doc__ = fn.__name__, fn.__doc__
        call.__signature__ = __import__("inspect").signature(fn)
        return call

    @srv.tool()
    @guarded
    def aegis_scan(path: str = ".", limit: int = 50) -> dict:
        """Scan a directory in the workspace for quantum-vulnerable cryptography. Returns counts, the ranked findings
        (stable IDs, confidence, HNDL/TNFL axes) and paths to inventory.json and SARIF."""
        return tools.scan(path, limit)

    @srv.tool()
    @guarded
    def aegis_plan(path: str = ".") -> dict:
        """List migration work items with their eligibility under the pilot scope, and why other findings are not
        planned. Only eligible work items can be qualified."""
        return tools.plan(path)

    @srv.tool()
    @guarded
    def aegis_context(path: str, work_item: str) -> dict:
        """Everything needed to write the patch for one work item: task, files, allowed paths and dependencies, a
        seed example, the patch and tests JSON schemas, and the requirements the gate enforces."""
        return tools.context(path, work_item)

    @srv.tool()
    @guarded
    def aegis_qualify_patch(path: str, work_item: str, diff: str, test_files: list[dict], rationale: str,
                            new_dependencies: list[dict] | None = None, key_material_changes: list[dict] | None = None,
                            api_preserved: bool = True, covers: dict | None = None, pr_title: str = "",
                            pr_summary: str = "", agent: str = "unknown-agent") -> dict:
        """Submit a unified diff and differential tests for one work item. Aegis applies it with the guarded
        applier, runs the existing and new tests in the --network none sandbox and the patch-derived mutation gate,
        and signs the result. Returns SHIP with the attestation path, or HOLD with deterministic feedback to revise.
        test_files: [{"path", "content"}]. agent: your name (recorded, self-reported). Attempts are budgeted."""
        return tools.qualify_patch(path, work_item, diff, test_files, rationale, new_dependencies,
                                   key_material_changes, api_preserved, covers, pr_title, pr_summary, agent)

    @srv.tool()
    @guarded
    def aegis_verify(record: str, trusted: list[str], max_baseline_failures: int = 0) -> dict:
        """Verify a signed run record or bundle against pinned signer fingerprints (required): the ML-DSA-65
        signature, the pinned signer, and (for a run record) the inventory, plan and Merkle hashes recomputed from its
        evidence. max_baseline_failures (default 0): a format 1.4 bundle, which signs tests that already failed
        before the patch, verifies only when this is at least their count. Eligibility and other policy flags: use
        the standalone tools/aegis-verify.py."""
        return tools.verify(record, trusted, max_baseline_failures)

    @srv.tool()
    @guarded
    def aegis_explain_hold(verdict: str) -> dict:
        """Explain a HOLD verdict and what to do about it."""
        return tools.explain_hold(verdict)

    @srv.tool()
    @guarded
    def aegis_fleet_status() -> dict:
        """Fleet migration status: per-service mode, open code PRs, holds, what blocks the next step, violations and
        unconfirmed suggested trust edges. Refreshes pull request states from the forge and records merged or closed
        PRs in the fleet ledger (writer-key entries pr_merged / pr_closed)."""
        return tools.fleet_status()

    @srv.tool()
    @guarded
    def aegis_fleet_plan() -> dict:
        """The fleet planner's next actions per service (allowed or blocked, with reasons). Read-only."""
        return tools.fleet_plan()

    @srv.tool()
    @guarded
    def aegis_fleet_discover() -> dict:
        """Look for undeclared signer-verifier relationships in the fleet's repositories. Records only unconfirmed
        suggestions; a human operator accepts or rejects them at a terminal."""
        return tools.fleet_discover()

    @srv.tool()
    @guarded
    def aegis_fleet_next() -> dict:
        """Run the next fleet step. A dry run (no pushes, no model calls) unless the server operator started it with
        --fleet-execute; nothing you pass can change that."""
        return tools.fleet_next()

    return srv


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="aegis mcp", description="Aegis-PQC MCP server (stdio)")
    ap.add_argument("--workspace", default=os.getcwd(), help="root every path argument must stay inside (default: cwd)")
    ap.add_argument("--transport", default="stdio", choices=["stdio"])
    ap.add_argument("--sandbox", default="docker", choices=["docker", "none"])
    ap.add_argument("--allow-unsandboxed", action="store_true",
                    help="operator opt-in for --sandbox none (tests then run on the host; never set by the agent)")
    ap.add_argument("--image", default=None, help="sandbox image (default: the engine default)")
    ap.add_argument("--max-attempts", type=int, default=4, help="patch attempts per work item across calls")
    ap.add_argument("--reset-budgets", action="store_true", help="reset attempt budgets and exit")
    ap.add_argument("--rollout", default=None, choices=["staged", "cutover"],
                    help="rollout strategy for Python items (default: from scope, staged in pilot-v3); server "
                         "configuration only, never a tool argument")
    ap.add_argument("--fleet-execute", action="store_true",
                    help="let aegis_fleet_next execute (push branches, call the model); default is a dry run. "
                         "Operator opt-in, never a tool argument")
    ap.add_argument("--manifest", default="aegis-fleet.toml", help="fleet manifest, relative to --workspace")
    ap.add_argument("--fleet-dir", default=".aegis-fleet", help="fleet ledger directory, relative to --workspace")
    ap.add_argument("--provider", default=None, choices=["anthropic", "bedrock", "vertex", "foundry", "openai-compat"],
                    help="model provider for --fleet-execute (default: the manifest's, else anthropic)")
    for f in ("model", "base-url", "region", "project"):
        ap.add_argument(f"--{f}", default=None, help=f"model {f} for --fleet-execute")
    a = ap.parse_args(argv)
    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="aegis-mcp %(levelname)s %(message)s")
    if a.reset_budgets:
        Budget(a.max_attempts).reset()
        print("attempt budgets reset", file=sys.stderr)
        return 0
    if a.sandbox == "none" and not a.allow_unsandboxed:
        print("--sandbox none needs --allow-unsandboxed (operator opt-in)", file=sys.stderr)
        return 2
    try:
        tools = AegisTools(a.workspace, a.sandbox, a.image, a.max_attempts, a.allow_unsandboxed, rollout=a.rollout,
                           fleet_execute=a.fleet_execute, manifest=a.manifest, fleet_dir=a.fleet_dir,
                           provider={k: v for k, v in (("provider", a.provider), ("model", a.model),
                                                       ("base_url", a.base_url), ("region", a.region),
                                                       ("project", a.project)) if v})
    except WorkspaceError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    log.info("workspace %s, sandbox %s", tools.ws.root, a.sandbox)
    build_server(tools).run(a.transport)
    return 0
