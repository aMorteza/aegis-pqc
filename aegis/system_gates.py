"""Layer 5: system-level attestation gates (bundle format 1.5).

A SHIP must rest on more than the mutation gate. Format 1.5 signs three system-level gates next to it:

  taint_sinks_clean            Layer 2 (`aegis/taint_sinks.py`) over the item's patched, non-test Python files: no
                               unresolved byte-equality, map-key, hash or bounded-size sink for a PQC artifact, and
                               every file parsed. The full findings list stays in the run record; the bundle signs
                               its counts and SHA3-256.
  state_equivalence_fuzz_runs  The patched tree's own test suite (which must carry the equivalence, tamper and
                               classical-rejection tests) run again under varied entropy. Seeded runs fix str/bytes
                               hash randomization (PYTHONHASHSEED=<seed>) and export AEGIS_ENTROPY_SEED=<seed> for
                               suites that opt in to reading it; unseeded runs use PYTHONHASHSEED=random and no
                               AEGIS_ENTROPY_SEED. `random`, `os.urandom` and pqcrypto are never seeded, in any run:
                               hedged ML-DSA and ML-KEM output stays randomized, and a seeded run is NOT a
                               deterministic run. Every run must pass, under both regimes. These are entropy re-runs
                               of the suite, not a separate stateful differential harness.
  transport_boundary_check     Serialized wire objects (cookies, headers, JWT/JWS tokens, UDP datagrams) carrying a
                               PQC artifact, sized against the transport caps (MTU-derived datagram payload
                               included). Caps come from the pristine tree's `.aegis/transport-caps.json`, else
                               `taint_sinks.RECOMMENDED_CAPS`, so a patch cannot loosen them. The bundle signs every
                               object checked; the gate passes only when each fits.

Each gate is {"status": "passed" | "failed" | "not_applicable", ...} and is checkable from its signed numbers alone
(see `problems`). `not_applicable` carries a reason and is used only where Layer 2 / the entropy runner cannot reach
(non-Python items); a relying party that needs full coverage rejects it (`--require-system-gates`).

The validation block below is copied verbatim into tools/aegis-verify.py (tests enforce parity).
"""
from __future__ import annotations

import hashlib
import json
import os

# ---- BEGIN SHARED SYSTEM GATES (verbatim copy in tools/aegis-verify.py; tests enforce parity) ----
SYSTEM_GATES_VERSION = "1.5"
SYSTEM_GATES_SCHEMA = "aegis/system-gates/v1"
SYSTEM_GATE_NAMES = ("state_equivalence_fuzz_runs", "taint_sinks_clean", "transport_boundary_check")
SYSTEM_GATE_STATUSES = ("passed", "failed", "not_applicable")
TAINT_SINK_KINDS = ("equality", "hash", "map_key", "size")
ENTROPY_REGIMES = ("seeded", "unseeded")


def system_gates_sha3(obj):
    """SHA3-256 hex of canonical JSON (sorted keys, compact, UTF-8): the hash every gate evidence field signs."""
    data = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
    return hashlib.sha3_256(data).hexdigest()


def _sg_int(x):
    return type(x) is int and x >= 0


def _sg_hex64(x):
    return isinstance(x, str) and len(x) == 64 and all(c in "0123456789abcdef" for c in x)


def _sg_reason(g):
    return isinstance(g.get("reason"), str) and g["reason"].strip() != ""


def system_gate_problems(sg):
    """Why a signed system_gates field is malformed or self-inconsistent ([] when it is sound). Never raises."""
    if not isinstance(sg, dict):
        return ["system_gates is not an object"]
    out = []
    if sg.get("schema") != SYSTEM_GATES_SCHEMA:
        out.append("system_gates.schema is not " + SYSTEM_GATES_SCHEMA)
    gates = sg.get("gates")
    if not isinstance(gates, dict):
        return out + ["system_gates.gates is not an object"]
    if sorted(gates) != list(SYSTEM_GATE_NAMES):
        out.append("system_gates.gates must hold exactly " + ", ".join(SYSTEM_GATE_NAMES))
    for name in SYSTEM_GATE_NAMES:
        g = gates.get(name)
        if not isinstance(g, dict) or g.get("status") not in SYSTEM_GATE_STATUSES:
            out.append(f"{name}: missing, or status not one of {', '.join(SYSTEM_GATE_STATUSES)}")
            continue
        st = g["status"]
        if st == "not_applicable":
            if not _sg_reason(g):
                out.append(f"{name}: not_applicable needs a reason")
            continue
        if name == "taint_sinks_clean":
            counts = g.get("counts")
            ok = (isinstance(counts, dict) and sorted(counts) == list(TAINT_SINK_KINDS)
                  and all(_sg_int(v) for v in counts.values()) and _sg_int(g.get("unresolved"))
                  and _sg_int(g.get("files_scanned")) and _sg_int(g.get("files_unparsed"))
                  and _sg_hex64(g.get("findings_sha3")))
            if not ok:
                out.append(f"{name}: malformed fields")
            elif g["unresolved"] != sum(counts.values()):
                out.append(f"{name}: unresolved != sum(counts)")
            elif (st == "passed") != (g["unresolved"] == 0 and g["files_unparsed"] == 0):
                out.append(f"{name}: status {st} contradicts unresolved={g['unresolved']}, "
                           f"files_unparsed={g['files_unparsed']}")
        elif name == "state_equivalence_fuzz_runs":
            runs = g.get("runs")
            ok = isinstance(runs, list) and all(
                isinstance(r, dict) and r.get("regime") in ENTROPY_REGIMES and type(r.get("passed")) is bool
                and type(r.get("returncode")) is int
                and ((r["regime"] == "seeded" and _sg_int(r.get("seed"))) or
                     (r["regime"] == "unseeded" and "seed" not in r))
                for r in runs) and _sg_int(g.get("total_runs")) and _sg_int(g.get("passed_runs"))
            if not ok:
                out.append(f"{name}: malformed fields")
                continue
            passed = sum(1 for r in runs if r["passed"])
            regimes = {r["regime"] for r in runs}
            if g["total_runs"] != len(runs) or g["passed_runs"] != passed:
                out.append(f"{name}: total_runs/passed_runs do not match the runs")
            elif (st == "passed") != (passed == len(runs) and regimes == set(ENTROPY_REGIMES)):
                out.append(f"{name}: status {st} contradicts the runs (both regimes, every run passing)")
        else:
            caps, objs = g.get("caps"), g.get("objects")
            ok = (isinstance(caps, dict) and caps != {} and all(isinstance(k, str) and _sg_int(v) and v > 0
                                                               for k, v in caps.items())
                  and _sg_hex64(g.get("caps_sha3")) and isinstance(objs, list)
                  and all(isinstance(o, dict) and isinstance(o.get("sink"), str) and _sg_int(o.get("needed"))
                          and _sg_int(o.get("cap")) for o in objs)
                  and _sg_int(g.get("objects_checked")) and _sg_int(g.get("violations")))
            if not ok:
                out.append(f"{name}: malformed fields")
                continue
            over = sum(1 for o in objs if o["needed"] > o["cap"])
            if g["caps_sha3"] != system_gates_sha3(caps):
                out.append(f"{name}: caps_sha3 does not match caps")
            elif g["objects_checked"] != len(objs) or g["violations"] != over:
                out.append(f"{name}: objects_checked/violations do not match the objects")
            elif (st == "passed") != (over == 0):
                out.append(f"{name}: status {st} contradicts {over} oversized object(s)")
    return out


def system_gates_passed(sg, require=False):
    """Every gate passed (not_applicable counts only when require is False). False for a malformed field."""
    if system_gate_problems(sg):
        return False
    ok = ("passed",) if require else ("passed", "not_applicable")
    return all(sg["gates"][n]["status"] in ok for n in SYSTEM_GATE_NAMES)


def system_gates_rejection(bundle, require=False):
    """The one relying-party decision on system gates, shared by every verifier path: None when accepted, else why.
    A format 1.5 bundle must carry a sound system_gates field, and a 1.5 SHIP needs every gate passed (or
    not_applicable, unless require). A system_gates field under any other version is malformed. With require (the
    relying party needs system-level evidence) a bundle older than 1.5, or a not_applicable gate, is rejected."""
    if not isinstance(bundle, dict):
        return "bundle is not an object"
    v15 = bundle.get("bundle_version") == SYSTEM_GATES_VERSION
    if not v15 and "system_gates" not in bundle:
        return ("bundle format %s has no system gates (needs %s)" % (bundle.get("bundle_version"),
                                                                     SYSTEM_GATES_VERSION)) if require else None
    if not v15:
        return "a system_gates field is malformed outside bundle format " + SYSTEM_GATES_VERSION
    if "system_gates" not in bundle:
        return "bundle format 1.5 omits its system_gates field"
    bad = system_gate_problems(bundle["system_gates"])
    if bad:
        return "bundle format 1.5 has malformed system gates: " + "; ".join(bad)
    gates = bundle["system_gates"]["gates"]
    failed = [n for n in SYSTEM_GATE_NAMES if gates[n]["status"] == "failed"]
    if str(bundle.get("verdict", "")).startswith("SHIP") and failed:
        return "SHIP verdict with failing system gate(s): " + ", ".join(failed)
    if require:
        na = [n for n in SYSTEM_GATE_NAMES if gates[n]["status"] == "not_applicable"]
        if na:
            return "system gate(s) not applicable, but required: " + ", ".join(na)
    return None


def system_gates_evidence_problems(bundle, evidence):
    """Run-record check for a 1.5 bundle: the unsigned evidence lists hash to what the bundle signs. [] when sound."""
    sg = bundle.get("system_gates") if isinstance(bundle, dict) else None
    if not isinstance(sg, dict) or not isinstance(sg.get("gates"), dict):
        return ["no system gates to check evidence against"]
    if not isinstance(evidence, dict):
        return ["run record omits system_gates_evidence"]
    out = []
    g = sg["gates"].get("taint_sinks_clean")
    if isinstance(g, dict) and g.get("status") != "not_applicable":
        ev = evidence.get("taint_sinks_clean")
        if not isinstance(ev, list):
            out.append("taint_sinks_clean evidence missing")
        elif system_gates_sha3(ev) != g.get("findings_sha3"):
            out.append("taint_sinks_clean evidence does not match findings_sha3")
        elif len(ev) != g.get("unresolved"):
            out.append("taint_sinks_clean evidence count does not match unresolved")
    return out
# ---- END SHARED SYSTEM GATES ----


def _is_test_file(rel: str) -> bool:
    parts = rel.replace(os.sep, "/").split("/")
    base = parts[-1]
    return (any(p in ("tests", "test") for p in parts[:-1]) or base.startswith("test_")
            or base.endswith("_test.py") or base == "conftest.py")


def _na(reason: str) -> dict:
    return {"status": "not_applicable", "reason": reason}


def item_python_files(tree: str, files) -> list[str]:
    return sorted(f for f in files if f.endswith(".py") and not _is_test_file(f)
                  and os.path.isfile(os.path.join(tree, f)))


def load_caps(pristine: str) -> dict:
    """Transport caps from the pristine tree (`.aegis/transport-caps.json`), else the recommended defaults.
    A present but malformed file raises: a cap the operator meant to set must not silently fall back."""
    from .taint_sinks import RECOMMENDED_CAPS
    p = os.path.join(pristine, ".aegis", "transport-caps.json")
    if not os.path.exists(p):
        return dict(RECOMMENDED_CAPS)
    with open(p, encoding="utf-8") as fh:
        caps = json.load(fh)
    if not (isinstance(caps, dict) and caps and all(isinstance(k, str) and type(v) is int and v > 0
                                                     for k, v in caps.items())):
        raise ValueError(".aegis/transport-caps.json must map transport names to positive integer caps")
    unknown = set(caps) - set(RECOMMENDED_CAPS)
    if unknown:
        raise ValueError(f".aegis/transport-caps.json: unknown transport(s) {sorted(unknown)}; "
                         f"known: {sorted(RECOMMENDED_CAPS)}")
    return caps


def _scan(tree: str, files: list[str], caps: dict):
    from . import taint_sinks
    findings, fits, unparsed = [], [], 0
    for rel in files:
        try:
            with open(os.path.join(tree, rel), encoding="utf-8-sig") as fh:  # a UTF-8 BOM is valid source
                res = taint_sinks.scan_source(fh.read(), rel, caps)
        except (SyntaxError, UnicodeDecodeError, ValueError):
            unparsed += 1
            continue
        findings += res.findings
        fits += res.constraints_ok
    return findings, fits, unparsed


def _transport_sink(sink: str) -> bool:
    return sink in ("cookie", "header", "token") or sink.startswith("datagram")


def taint_gate(tree: str, files) -> tuple[dict, list]:
    """(signed gate, unsigned evidence list). Layer 2 with no transport caps: those belong to the transport gate."""
    py = item_python_files(tree, files)
    if not py:
        return _na("no Python files in the work item (Layer 2 reads Python only)"), []
    from dataclasses import asdict
    findings, _fits, unparsed = _scan(tree, py, {})
    ev = sorted((asdict(f) for f in findings), key=lambda d: (d["file"], d["line"], d["sink_kind"], d["sink"]))
    ev = json.loads(json.dumps(ev))  # tuples -> lists, exactly as the run record stores them
    counts = {k: sum(1 for f in ev if f["sink_kind"] == k) for k in TAINT_SINK_KINDS}
    gate = {"status": "passed" if not ev and not unparsed else "failed", "files_scanned": len(py) - unparsed,
            "files_unparsed": unparsed, "unresolved": len(ev), "counts": counts, "findings_sha3": system_gates_sha3(ev)}
    return gate, ev


def transport_gate(tree: str, files, caps: dict) -> dict:
    py = item_python_files(tree, files)
    if not py:
        return _na("no Python files in the work item (Layer 2 reads Python only)")
    findings, fits, _unparsed = _scan(tree, py, caps)
    objs = sorted(({"file": f.file, "line": f.line, "sink": f.sink, "artifact": f.artifact, "needed": f.needed,
                    "cap": f.cap, "unit": f.unit}
                   for f in findings + fits if f.sink_kind == "size" and _transport_sink(f.sink) and f.cap is not None),
                  key=lambda o: (o["file"], o["line"], o["sink"]))
    over = sum(1 for o in objs if o["needed"] > o["cap"])
    return {"status": "passed" if not over else "failed", "caps": dict(sorted(caps.items())),
            "caps_sha3": system_gates_sha3(dict(sorted(caps.items()))), "objects": objs,
            "objects_checked": len(objs), "violations": over}


def entropy_commands(cmd: list[str], seeds=(0,), unseeded: int = 1) -> list[tuple[dict, list[str]]]:
    """[(run metadata, argv)] for the entropy re-runs. `env` sets the variables under both sandbox backends."""
    out = [({"regime": "seeded", "seed": s}, ["env", f"PYTHONHASHSEED={s}", f"AEGIS_ENTROPY_SEED={s}", *cmd])
           for s in seeds]
    out += [({"regime": "unseeded"}, ["env", "-u", "AEGIS_ENTROPY_SEED", "PYTHONHASHSEED=random", *cmd])
            for _ in range(unseeded)]
    return out


def fuzz_gate(runs: list[dict] | None, reason: str = "") -> dict:
    if runs is None:
        return _na(reason or "entropy re-runs not available for this item")
    ok = all(r["passed"] for r in runs) and {r["regime"] for r in runs} == set(ENTROPY_REGIMES)
    return {"status": "passed" if ok else "failed", "runs": runs, "total_runs": len(runs),
            "passed_runs": sum(1 for r in runs if r["passed"])}


def build(taint: dict, fuzz: dict, transport: dict) -> dict:
    return {"schema": SYSTEM_GATES_SCHEMA, "gates": {"taint_sinks_clean": taint, "state_equivalence_fuzz_runs": fuzz,
                                                     "transport_boundary_check": transport}}


def failed_names(sg: dict) -> list[str]:
    return [n for n in SYSTEM_GATE_NAMES if sg["gates"][n]["status"] == "failed"]
