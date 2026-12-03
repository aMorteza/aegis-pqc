"""Scanner accuracy harness: precision / recall of any scanner over a labelled corpus.

Corpus layout (default ``bench/scanner-corpus``)::

    files/<language>/...   source, manifests, configs, PEM (scanned as-is)
    labels.jsonl           one label per line, schema in labels.schema.json

Matching model (closed world):
  * A finding is a TP when it lands inside a positive label's line span on the
    same path and its rule is the label's ``rule_id`` or one of ``accept_rules``.
    Recall is credited to the label's ``rule_id``; precision to the finding's rule.
  * A second finding on an already-matched positive label is a ``duplicate``:
    reported, but neither TP nor FP (line-level tolerance for a regex scanner
    that fires on several lines of one multi-line call).
  * A finding inside an ``expected: null`` (ignore) label is excluded.
  * Every other finding is a FP, attributed to the negative label's evidence
    pattern on that line, else ``wrong_rule`` (a positive for another rule is
    there), else ``unlabelled``.
  * Undefined metrics are ``None`` (no findings => no precision; no positives =>
    no recall), never 0 or 1.

Recall regression is label-level: the baseline stores which positive label ids
each rule detected; the gate fails when any of those (still in the corpus) is
missed. Adding labels therefore never causes a false regression.
"""
import argparse, hashlib, importlib, json, os, sys

from .rules import RULES

RULE_IDS = [r[0] for r in RULES]
POSITIVE_EVIDENCE = {"import", "call", "type_use", "wrapper_call",
                     "manifest_dependency", "pem_parsed", "config_key"}
NEGATIVE_EVIDENCE = {"comment", "docstring", "string_literal", "log_message",
                     "identifier", "unrelated_word", "mock", "safe_variant"}
IGNORE_EVIDENCE = {"ambiguous"}
LANGS = {"python", "go", "rust", "typescript", "java", "c", "cpp", "csharp", "config"}
REQUIRED = ("id", "path", "line", "rule_id", "expected", "evidence")
OPTIONAL = ("end_line", "accept_rules", "context", "anchor", "note")
DEFAULT_CORPUS = os.path.join("bench", "scanner-corpus")
DEFAULT_CONFIG = os.path.join("bench", "scanner-gate.json")
DEFAULT_SCANNER = "aegis.scanner:scan_path"
# A finding spanning more lines than this is matched on its start line only, so a
# whole-function or whole-file span cannot claim whatever positive sits inside it
# (or hide inside an ignore label).
MAX_MATCH_SPAN = 6


class LabelError(ValueError):
    pass


def language_of(path):
    return path.replace("\\", "/").split("/", 1)[0]


def _ratio(a, b):
    return None if b == 0 else round(a / b, 4)


# ---------------------------------------------------------------- labels
def parse_label(rec, files_root=None, _cache=None):
    """Validate one label dict; return a normalized copy. Raises LabelError."""
    if not isinstance(rec, dict):
        raise LabelError("label must be a JSON object")
    lid = rec.get("id", "?")
    missing = [k for k in REQUIRED if k not in rec]
    if missing:
        raise LabelError(f"{lid}: missing fields {missing}")
    extra = set(rec) - set(REQUIRED) - set(OPTIONAL)
    if extra:
        raise LabelError(f"{lid}: unknown fields {sorted(extra)}")
    exp, ev, rule = rec["expected"], rec["evidence"], rec["rule_id"]
    if exp not in (True, False, None):
        raise LabelError(f"{lid}: expected must be true, false or null")
    allowed = POSITIVE_EVIDENCE if exp is True else NEGATIVE_EVIDENCE if exp is False else IGNORE_EVIDENCE
    if ev not in allowed:
        raise LabelError(f"{lid}: evidence {ev!r} not valid for expected={exp}")
    if rule != "*" and rule not in RULE_IDS:
        raise LabelError(f"{lid}: unknown rule_id {rule!r}")
    if rule == "*" and exp is True:
        raise LabelError(f"{lid}: a positive label needs a concrete rule_id")
    for r in rec.get("accept_rules", []):
        if r not in RULE_IDS:
            raise LabelError(f"{lid}: unknown accept rule {r!r}")
    line, end = rec["line"], rec.get("end_line", rec["line"])
    if not (isinstance(line, int) and isinstance(end, int)) or line < 1 or end < line:
        raise LabelError(f"{lid}: bad span {line}..{end}")
    path = rec["path"]
    if path.startswith("/") or ".." in path.split("/"):
        raise LabelError(f"{lid}: path must be relative inside the corpus")
    if language_of(path) not in LANGS:
        raise LabelError(f"{lid}: top-level dir must be one of {sorted(LANGS)}")
    if files_root is not None:
        full = os.path.join(files_root, path)
        if not os.path.isfile(full):
            raise LabelError(f"{lid}: file not found: {path}")
        if "anchor" in rec:
            cache = _cache if _cache is not None else {}
            if full not in cache:
                cache[full] = open(full, encoding="utf-8", errors="ignore").read().split("\n")
            lines = cache[full]
            if line > len(lines) or rec["anchor"] not in lines[line - 1]:
                raise LabelError(f"{lid}: anchor {rec['anchor']!r} not on line {line} of {path} (line drift? run --fix-lines)")
    out = dict(rec)
    out["end_line"] = end
    out["accept"] = {rule, *rec.get("accept_rules", [])} if exp is True else set()
    out["language"] = language_of(path)
    return out


def load_labels(corpus_dir, check_files=True):
    labels_path = os.path.join(corpus_dir, "labels.jsonl")
    files_root = os.path.join(corpus_dir, "files") if check_files else None
    labels, seen, cache, errors = [], set(), {}, []
    with open(labels_path, encoding="utf-8") as fh:
        for n, raw in enumerate(fh, 1):
            if not raw.strip():
                continue
            try:
                obj = json.loads(raw)
            except json.JSONDecodeError as e:
                errors.append(f"labels.jsonl:{n}: {e}")
                continue
            lid = obj.get("id") if isinstance(obj, dict) else None
            if lid in seen:
                errors.append(f"labels.jsonl:{n}: duplicate id {lid}")
            seen.add(lid)
            try:
                labels.append(parse_label(obj, files_root, cache))
            except LabelError as e:
                errors.append(f"labels.jsonl:{n}: {e}")
    if errors:
        raise LabelError("\n".join(errors))
    return labels


def fix_lines(corpus_dir):
    """Re-anchor drifted labels: move `line` (and span) to the unique line holding the anchor."""
    labels_path = os.path.join(corpus_dir, "labels.jsonl")
    files_root = os.path.join(corpus_dir, "files")
    recs = [json.loads(l) for l in open(labels_path, encoding="utf-8") if l.strip()]
    moved, problems = 0, []
    for r in recs:
        if "anchor" not in r:
            continue
        lines = open(os.path.join(files_root, r["path"]), encoding="utf-8", errors="ignore").read().split("\n")
        if r["line"] <= len(lines) and r["anchor"] in lines[r["line"] - 1]:
            continue
        hits = [i for i, l in enumerate(lines, 1) if r["anchor"] in l]
        if len(hits) != 1:
            problems.append(f"{r['id']}: anchor found on lines {hits}; fix by hand")
            continue
        delta = hits[0] - r["line"]
        r["line"] += delta
        if "end_line" in r:
            r["end_line"] += delta
        moved += 1
    with open(labels_path, "w", encoding="utf-8") as fh:
        for r in recs:
            fh.write(json.dumps(r) + "\n")
    return moved, problems


def corpus_digest(corpus_dir):
    h = hashlib.sha256()
    paths = [os.path.join(b, fn) for b, _d, fs in os.walk(corpus_dir) for fn in fs]
    for p in sorted(paths, key=lambda p: os.path.relpath(p, corpus_dir).replace(os.sep, "/")):
        rel = os.path.relpath(p, corpus_dir).replace(os.sep, "/")
        if rel == "labels.jsonl" or rel.startswith("files/"):
            h.update(rel.encode() + b"\0" + open(p, "rb").read() + b"\0")
    return h.hexdigest()


# ---------------------------------------------------------------- scanners
def load_scanner(spec):
    mod, _, fn = spec.partition(":")
    if not fn:
        raise ValueError(f"scanner spec must be module:function, got {spec!r}")
    return getattr(importlib.import_module(mod), fn)


def normalize_findings(raw, root):
    """Accept an inventory dict ({'findings': [...]}) or a list. Each finding needs a
    rule (rule|rule_id), a path (file|path, absolute or relative to root) and a line
    (line, or span{start,end} / start_line+end_line). Returns (findings, dropped):
    findings missing any of these are counted, never silently lost."""
    items = raw.get("findings", []) if isinstance(raw, dict) else list(raw)
    out, dropped = [], 0
    for f in items:
        rule = f.get("rule") or f.get("rule_id")
        path = f.get("file") or f.get("path")
        if isinstance(f.get("span"), dict):
            start, end = f["span"].get("start"), f["span"].get("end")
        else:
            start = f.get("line") or f.get("start_line")
            end = f.get("end_line") or start
        if not rule or not path or not isinstance(start, int) or start < 1:
            dropped += 1
            continue
        if os.path.isabs(path):
            path = os.path.relpath(path, root)
        out.append({"rule": rule, "path": path.replace(os.sep, "/"), "line": int(start),
                    "end_line": int(end or start), "source": f.get("source", "")})
    out.sort(key=lambda f: (f["path"], f["line"], f["rule"]))
    return out, dropped


def run_scanner(spec, files_root):
    return normalize_findings(load_scanner(spec)(files_root), files_root)


# ---------------------------------------------------------------- scoring
def _blank():
    return {"tp": 0, "fp": 0, "fn": 0, "duplicates": 0, "positives": 0, "detected": 0}


def evaluate(labels, findings, files_root=None, dropped=0):
    by_path = {}
    for lab in labels:
        by_path.setdefault(lab["path"], []).append(lab)
    matched = {}          # label id -> first matching finding
    tp_list, fp_list, dups, ignored = [], [], [], []
    line_cache = {}

    def snippet(path, line):
        if files_root is None:
            return ""
        if path not in line_cache:
            try:
                line_cache[path] = open(os.path.join(files_root, path), encoding="utf-8", errors="ignore").read().split("\n")
            except OSError:
                line_cache[path] = []
        ls = line_cache[path]
        return ls[line - 1].strip()[:120] if 0 < line <= len(ls) else ""

    for f in findings:
        f_end = f["end_line"] if f["end_line"] - f["line"] < MAX_MATCH_SPAN else f["line"]
        here = [l for l in by_path.get(f["path"], []) if l["line"] <= f_end and f["line"] <= l["end_line"]]
        pos = [l for l in here if l["expected"] is True and f["rule"] in l["accept"]]
        if pos:
            pos.sort(key=lambda l: (l["id"] in matched, l["rule_id"] != f["rule"], l["end_line"] - l["line"], l["id"]))
            lab = pos[0]
            if lab["id"] in matched:
                dups.append({**f, "label": lab["id"]})
            else:
                matched[lab["id"]] = f
                tp_list.append({**f, "label": lab["id"]})
            continue
        if any(l["expected"] is None for l in here):
            ignored.append(f)
            continue
        neg = [l for l in here if l["expected"] is False]
        if neg:
            pattern, lab_id = neg[0]["evidence"], neg[0]["id"]
        elif any(l["expected"] is True for l in here):
            pattern, lab_id = "wrong_rule", next(l["id"] for l in here if l["expected"] is True)
        else:
            pattern, lab_id = "unlabelled", None
        fp_list.append({**f, "pattern": pattern, "label": lab_id, "snippet": snippet(f["path"], f["line"])})

    rules = sorted(set(RULE_IDS) | {f["rule"] for f in findings})
    per_rule = {r: _blank() for r in rules}
    per_lang = {g: _blank() for g in sorted(LANGS)}
    per_ev = {}
    for t in tp_list:
        per_rule[t["rule"]]["tp"] += 1
        per_lang.setdefault(language_of(t["path"]), _blank())["tp"] += 1
    for x in fp_list:
        per_rule[x["rule"]]["fp"] += 1
        per_lang.setdefault(language_of(x["path"]), _blank())["fp"] += 1
    for d in dups:
        per_rule[d["rule"]]["duplicates"] += 1
    detected = {r: [] for r in RULE_IDS}
    missed = []
    for lab in labels:
        if lab["expected"] is not True:
            continue
        hit = lab["id"] in matched
        for bucket in (per_rule[lab["rule_id"]], per_lang.setdefault(lab["language"], _blank()),
                       per_ev.setdefault(lab["evidence"], _blank())):
            bucket["positives"] += 1
            bucket["detected" if hit else "fn"] += 1
        if hit:
            detected[lab["rule_id"]].append(lab["id"])
        else:
            missed.append({"label": lab["id"], "rule_id": lab["rule_id"], "evidence": lab["evidence"],
                           "snippet": snippet(lab["path"], lab["line"])})
    for b in list(per_rule.values()) + list(per_lang.values()) + list(per_ev.values()):
        b["findings"] = b["tp"] + b["fp"]
        b["precision"] = _ratio(b["tp"], b["tp"] + b["fp"])
        b["recall"] = _ratio(b["detected"], b["positives"])
    tp, fp = len(tp_list), len(fp_list)
    npos = sum(1 for l in labels if l["expected"] is True)
    patterns = {}
    for x in fp_list:
        key = f"{x['pattern']}:{x['rule']}"
        p = patterns.setdefault(key, {"pattern": x["pattern"], "rule": x["rule"], "count": 0, "examples": []})
        p["count"] += 1
        if len(p["examples"]) < 3:
            p["examples"].append(f"{x['path']}:{x['line']}  {x['snippet']}")
    top = sorted(patterns.values(), key=lambda p: (-p["count"], p["pattern"], p["rule"]))
    fp_by_pattern = {}
    for x in fp_list:
        fp_by_pattern[x["pattern"]] = fp_by_pattern.get(x["pattern"], 0) + 1
    return {
        "overall": {"findings": tp + fp, "tp": tp, "fp": fp, "fn": npos - len(matched), "positives": npos,
                    "negatives_labelled": sum(1 for l in labels if l["expected"] is False),
                    "duplicates": len(dups), "ignored": len(ignored), "dropped": dropped,
                    "precision": _ratio(tp, tp + fp), "recall": _ratio(len(matched), npos)},
        "per_rule": per_rule, "per_language": per_lang,
        "per_evidence": dict(sorted(per_ev.items())),
        "fp_by_pattern": dict(sorted(fp_by_pattern.items())),
        "top_fp_patterns": top,
        "detected": {r: sorted(v) for r, v in detected.items()},
        "false_positives": [{k: x[k] for k in ("path", "line", "rule", "pattern", "label", "snippet")} for x in fp_list],
        "missed": sorted(missed, key=lambda m: m["label"]),
    }


def bench(corpus_dir=DEFAULT_CORPUS, scanner=DEFAULT_SCANNER):
    labels = load_labels(corpus_dir)
    files_root = os.path.join(corpus_dir, "files")
    findings, dropped = run_scanner(scanner, files_root)
    rep = evaluate(labels, findings, files_root, dropped)
    rep = {"schema": "aegis-scanner-bench/1", "scanner": scanner,
           "corpus_digest": corpus_digest(corpus_dir), "label_count": len(labels), **rep}
    return rep


# ---------------------------------------------------------------- gate
DEFAULT_GATE = {"precision_threshold": 0.95, "production_rules": [], "rule_thresholds": {},
                "recall_regression": True, "baseline": os.path.join("bench", "scanner-baseline.json")}


def load_gate_config(path=None):
    cfg = dict(DEFAULT_GATE)
    if path and os.path.exists(path):
        cfg.update({k: v for k, v in json.load(open(path, encoding="utf-8")).items() if not k.startswith("_")})
    return cfg


def gate(report, config, baseline=None, label_ids=None):
    """Return (ok, failures, notes). label_ids: positive ids currently in the corpus."""
    failures, notes = [], []
    dropped = report.get("overall", {}).get("dropped", 0)
    if dropped:
        failures.append(f"{dropped} finding(s) had no rule, path or valid line and could not be scored")
    prod = config.get("production_rules") or []
    if prod == "all" or prod == ["all"]:
        prod = list(RULE_IDS)
    for rule in prod:
        thr = config.get("rule_thresholds", {}).get(rule, config.get("precision_threshold", 0.95))
        stats = report["per_rule"].get(rule)
        p = stats["precision"] if stats else None
        if p is None:
            failures.append(f"{rule}: production rule has no findings (precision undefined)")
        elif p < thr:
            failures.append(f"{rule}: precision {p:.4f} < {thr} (tp={stats['tp']}, fp={stats['fp']})")
    if config.get("recall_regression", True) and baseline is not None:
        if baseline.get("corpus_digest") != report.get("corpus_digest"):
            notes.append("corpus changed since the baseline was written; regenerate it with --write-baseline")
        current_ids = set(label_ids) if label_ids is not None else None
        for rule, before in sorted(baseline.get("detected", {}).items()):
            now = set(report["detected"].get(rule, []))
            gone = sorted(i for i in before if i not in now and (current_ids is None or i in current_ids))
            removed = [i for i in before if current_ids is not None and i not in current_ids]
            if gone:
                failures.append(f"{rule}: recall regression, {len(gone)} previously detected label(s) now missed: "
                                + ", ".join(gone[:5]) + (" ..." if len(gone) > 5 else ""))
            if removed:
                notes.append(f"{rule}: {len(removed)} baseline label(s) no longer in corpus")
            gained = len(now - set(before))
            if gained:
                notes.append(f"{rule}: {gained} newly detected label(s)")
    return (not failures), failures, notes


# ---------------------------------------------------------------- output
def _fmt(x):
    return "  n/a" if x is None else f"{x:.3f}"


def render_table(report):
    rows = ["rule              prec   recall  tp  fp  fn  pos  dup",
            "----------------  -----  ------  --  --  --  ---  ---"]
    for rule, s in report["per_rule"].items():
        rows.append(f"{rule:<16}  {_fmt(s['precision'])}  {_fmt(s['recall'])}   {s['tp']:>3} {s['fp']:>3} {s['fn']:>3}  {s['positives']:>3}  {s['duplicates']:>3}")
    o = report["overall"]
    rows.append(f"{'OVERALL':<16}  {_fmt(o['precision'])}  {_fmt(o['recall'])}   {o['tp']:>3} {o['fp']:>3} {o['fn']:>3}  {o['positives']:>3}  {o['duplicates']:>3}")
    rows += ["", "language          prec   recall  tp  fp  fn  pos"]
    for g, s in report["per_language"].items():
        rows.append(f"{g:<16}  {_fmt(s['precision'])}  {_fmt(s['recall'])}   {s['tp']:>3} {s['fp']:>3} {s['fn']:>3}  {s['positives']:>3}")
    rows += ["", "evidence (recall)       recall  det  pos"]
    for e, s in report["per_evidence"].items():
        rows.append(f"{e:<22}  {_fmt(s['recall'])}  {s['detected']:>3}  {s['positives']:>3}")
    rows += ["", "top false-positive patterns"]
    for p in report["top_fp_patterns"][:8]:
        rows.append(f"  {p['count']:>3}  {p['pattern']:<15} {p['rule']:<15} e.g. {p['examples'][0]}")
    return "\n".join(rows)


def write_json(obj, path):
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, sort_keys=True)
        fh.write("\n")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="aegis bench-scanner",
                                 description="Precision/recall of a scanner over the labelled corpus.")
    ap.add_argument("--corpus", default=DEFAULT_CORPUS)
    ap.add_argument("--scanner", default=DEFAULT_SCANNER, help="module:function taking a root path")
    ap.add_argument("--out", help="write the JSON report here")
    ap.add_argument("--gate", action="store_true", help="exit 1 if precision/recall gate fails")
    ap.add_argument("--config", default=DEFAULT_CONFIG, help="gate config JSON")
    ap.add_argument("--baseline", help="baseline report (default: from config)")
    ap.add_argument("--production", help="comma-separated rule ids (or 'all') to gate on precision; overrides config")
    ap.add_argument("--threshold", type=float, help="precision threshold; overrides config")
    ap.add_argument("--write-baseline", action="store_true", help="write the report to the baseline path")
    ap.add_argument("--fix-lines", action="store_true", help="re-anchor drifted label line numbers, then exit")
    ap.add_argument("--json", action="store_true", help="print the JSON report instead of the table")
    a = ap.parse_args(argv)
    if a.fix_lines:
        moved, problems = fix_lines(a.corpus)
        print(f"moved {moved} label(s)")
        for p in problems:
            print("  " + p)
        return 1 if problems else 0
    try:
        rep = bench(a.corpus, a.scanner)
    except LabelError as e:
        print(f"label errors:\n{e}", file=sys.stderr)
        return 2
    cfg = load_gate_config(a.config)
    if a.production is not None:
        cfg["production_rules"] = [r for r in a.production.split(",") if r]
    if a.threshold is not None:
        cfg["precision_threshold"] = a.threshold
    base_path = a.baseline or cfg.get("baseline")
    if a.out:
        write_json(rep, a.out)
    if a.write_baseline:
        write_json(rep, base_path)
        print(f"baseline written: {base_path}", file=sys.stderr)
    print(json.dumps(rep, indent=2, sort_keys=True) if a.json else render_table(rep))
    if not a.gate:
        return 0
    baseline = json.load(open(base_path, encoding="utf-8")) if base_path and os.path.exists(base_path) else None
    if baseline is None:
        print(f"gate: no baseline at {base_path}; recall regression not checked", file=sys.stderr)
    pos_ids = [l["id"] for l in load_labels(a.corpus, check_files=False) if l["expected"] is True]
    ok, failures, notes = gate(rep, cfg, baseline, pos_ids)
    for n in notes:
        print(f"gate note: {n}", file=sys.stderr)
    for f in failures:
        print(f"GATE FAIL: {f}", file=sys.stderr)
    print("gate: PASS" if ok else "gate: FAIL", file=sys.stderr)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
