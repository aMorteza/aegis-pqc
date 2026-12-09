"""Escalation: every HOLD leaves a record a human will see.

Always on: each HOLD item is appended to `<out>/escalations.jsonl` with its classified kind, what to do next and the
SHA3-256 of the signed run record it came from. Opt-in only (an operator flag, off by default): an issue on the
repository's forge, one per (repository, work item, kind), never duplicated across runs. Escalation never changes a
verdict and never fails a run: a write or forge error is recorded in the result instead."""
from __future__ import annotations

import hashlib
import json
import os

from . import runrecord
from .holds import explain_hold

FILE = "escalations.jsonl"


def dedupe_key(repo: str, work_item: str, kind: str) -> str:
    return "aegis-esc-" + hashlib.sha3_256(f"{repo}\n{work_item}\n{kind}".encode()).hexdigest()[:16]


def entries(record: dict, repo: str) -> list[dict]:
    """One entry per item whose verdict is a HOLD (NOT REQUESTED and SHIP are never escalated)."""
    sha = runrecord.record_sha3(record)
    out = []
    for it in record.get("items", []):
        verdict = str(it.get("verdict") or "")
        if not verdict.startswith("HOLD"):
            continue
        e = explain_hold(verdict)
        out.append({"kind": "aegis-escalation", "repo": repo, "work_item": it.get("id"), "verdict": verdict,
                    "hold_kind": e["kind"], "explanation": e["explanation"], "action": e["action"],
                    "next_step": e["next_step"], "run_record_sha3": sha,
                    "run_finished_utc": record.get("finished_utc"),
                    "dedupe_key": dedupe_key(repo, str(it.get("id")), e["kind"])})
    return out


def write(out_dir: str, items: list[dict]) -> str | None:
    """Write this run's entries to <out_dir>/escalations.jsonl, replacing any earlier run's file (it shares the
    run record's lifecycle: every line cites the record beside it). Returns None, or the error type name."""
    path = os.path.join(out_dir, FILE)
    try:
        if not items:
            if os.path.exists(path):
                os.unlink(path)
            return None
        with open(path, "w", encoding="utf-8") as f:
            for e in items:
                f.write(json.dumps(e, sort_keys=True) + "\n")
    except OSError as e:
        return type(e).__name__
    return None


def _issue(e: dict) -> tuple[str, str]:
    title = f"Aegis HOLD: {e['work_item']} ({e['hold_kind']}) [{e['dedupe_key']}]"
    body = (f"Aegis-PQC held work item `{e['work_item']}`.\n\n"
            f"**Verdict:** {e['verdict'][:500]}\n\n**Kind:** {e['hold_kind']} (agent action: {e['action']})\n\n"
            f"**What to do:** {e['explanation']}\n\n"
            f"Run record SHA3-256: `{e['run_record_sha3']}`\n\n"
            "This issue is opened once per work item and HOLD kind; later runs with the same HOLD do not open another.")
    return title, body


def to_forge(forge, repo: str, items: list[dict]) -> list[dict]:
    """Open one issue per entry unless an open issue already carries its dedupe key. Per-entry result:
    {"dedupe_key", "status": "opened"|"exists"|"failed", "url"?, "error"?}."""
    results = []
    for e in items:
        r = {"dedupe_key": e["dedupe_key"]}
        try:
            url = forge.find_issue(repo, e["dedupe_key"])
            if url:
                r.update(status="exists", url=url)
            else:
                title, body = _issue(e)
                r.update(status="opened", url=forge.create_issue(repo, title, body))
        except Exception as ex:  # a forge outage must not touch the run
            r.update(status="failed", error=type(ex).__name__)
        results.append(r)
    return results


def escalate(out_dir: str, record: dict, repo: str, forge=None, forge_repo: str | None = None) -> dict:
    """Write the local escalation entries and, only when a forge and forge_repo are given, open issues."""
    items = entries(record, repo)
    result = {"count": len(items), "file": FILE if items else None, "entries": items}
    err = write(out_dir, items)
    if err:
        result["write_error"] = err
    if forge is not None and forge_repo and items:
        result["forge"] = to_forge(forge, forge_repo, items)
    return result
