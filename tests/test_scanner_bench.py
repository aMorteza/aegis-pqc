"""Tests for the scanner accuracy harness (aegis/scanner_bench.py) and its corpus."""
import ast, json, os

import pytest

from aegis import scanner_bench as sb

ROOT = os.path.join(os.path.dirname(__file__), "..")
CORPUS = os.path.join(ROOT, "bench", "scanner-corpus")
GATE_CFG = os.path.join(ROOT, "bench", "scanner-gate.json")


def lab(id, line, rule, expected, evidence, path="python/a.py", **kw):
    rec = {"id": id, "path": path, "line": line, "rule_id": rule, "expected": expected, "evidence": evidence, **kw}
    return sb.parse_label(rec)


def fnd(rule, line, path="python/a.py", end=None):
    return {"rule": rule, "path": path, "line": line, "end_line": end or line, "source": ""}


# ------------------------------------------------------------- metric math
def test_metrics_tp_fp_fn_and_patterns():
    labels = [lab("p1", 1, "RSA_KEYGEN", True, "call"),
              lab("p2", 2, "RSA_KEYGEN", True, "import"),
              lab("p3", 3, "ECDSA", True, "call"),
              lab("n1", 4, "*", False, "comment")]
    findings = [fnd("RSA_KEYGEN", 1), fnd("RSA_KEYGEN", 4), fnd("TLS_CLASSICAL", 9), fnd("ECDSA", 3)]
    r = sb.evaluate(labels, findings)
    o = r["overall"]
    assert (o["tp"], o["fp"], o["fn"], o["positives"]) == (2, 2, 1, 3)
    assert o["precision"] == 0.5 and o["recall"] == round(2 / 3, 4)
    rsa = r["per_rule"]["RSA_KEYGEN"]
    assert (rsa["tp"], rsa["fp"], rsa["fn"], rsa["precision"], rsa["recall"]) == (1, 1, 1, 0.5, 0.5)
    assert r["fp_by_pattern"] == {"comment": 1, "unlabelled": 1}
    assert r["detected"]["RSA_KEYGEN"] == ["p1"] and r["detected"]["ECDSA"] == ["p3"]
    assert [m["label"] for m in r["missed"]] == ["p2"]


def test_undefined_metrics_are_none_not_zero_or_one():
    r = sb.evaluate([lab("p1", 1, "X509", True, "call")], [])
    assert r["per_rule"]["X509"]["precision"] is None      # no findings
    assert r["per_rule"]["X509"]["recall"] == 0.0
    assert r["per_rule"]["DSA_DH"]["recall"] is None        # no positives
    assert r["overall"]["precision"] is None


def test_span_duplicates_ignore_wrong_rule_and_accept():
    labels = [lab("span", 10, "TLS_CLASSICAL", True, "call", end_line=13),
              lab("ign", 20, "*", None, "ambiguous"),
              lab("cert", 30, "X509", True, "pem_parsed", accept_rules=["RSA_KEYGEN"]),
              lab("jwt", 40, "JWT_CLASSICAL", True, "call")]
    findings = [fnd("TLS_CLASSICAL", 11), fnd("TLS_CLASSICAL", 12),   # TP + duplicate
                fnd("RSA_KEYGEN", 20),                               # ignored
                fnd("RSA_KEYGEN", 30),                               # accepted rule => TP, recall to X509
                fnd("RSA_KEYGEN", 40)]                               # wrong rule => FP
    r = sb.evaluate(labels, findings)
    o = r["overall"]
    assert (o["tp"], o["fp"], o["duplicates"], o["ignored"]) == (2, 1, 1, 1)
    assert r["per_rule"]["TLS_CLASSICAL"]["duplicates"] == 1
    assert r["per_rule"]["RSA_KEYGEN"]["tp"] == 1 and r["per_rule"]["RSA_KEYGEN"]["fp"] == 1
    assert r["per_rule"]["X509"]["recall"] == 1.0 and r["detected"]["X509"] == ["cert"]
    assert r["fp_by_pattern"] == {"wrong_rule": 1}
    assert r["per_rule"]["JWT_CLASSICAL"]["recall"] == 0.0


def test_span_finding_overlap_and_language_buckets():
    labels = [lab("g", 5, "ECDSA", True, "call", path="go/x.go"), lab("m", 1, "JWT_CLASSICAL", True, "manifest_dependency", path="config/a.yml")]
    r = sb.evaluate(labels, [fnd("ECDSA", 3, path="go/x.go", end=6)])
    assert r["per_language"]["go"]["recall"] == 1.0 and r["per_language"]["config"]["recall"] == 0.0
    assert r["per_evidence"]["manifest_dependency"]["recall"] == 0.0


def test_normalize_findings_accepts_inventory_list_and_spans(tmp_path):
    inv = {"findings": [{"rule": "ECDSA", "file": "go/k.go", "line": 3},
                        {"rule_id": "X509", "path": str(tmp_path / "java" / "A.java"), "span": {"start": 7, "end": 9}},
                        {"rule": "ECDSA"}, {"rule": "X509", "file": "config/a.pem", "line": 0}]}
    out, dropped = sb.normalize_findings(inv, str(tmp_path))
    assert dropped == 2
    assert out == [{"rule": "ECDSA", "path": "go/k.go", "line": 3, "end_line": 3, "source": ""},
                   {"rule": "X509", "path": "java/A.java", "line": 7, "end_line": 9, "source": ""}]


def test_wide_span_finding_cannot_claim_inner_labels():
    labels = [lab("p", 50, "RSA_KEYGEN", True, "call"), lab("i", 60, "*", None, "ambiguous")]
    r = sb.evaluate(labels, [fnd("RSA_KEYGEN", 1, end=200), fnd("RSA_KEYGEN", 58, end=200)])
    o = r["overall"]
    assert (o["tp"], o["fp"], o["ignored"]) == (0, 2, 0)
    r = sb.evaluate(labels, [fnd("RSA_KEYGEN", 48, end=52)])          # short spans still overlap
    assert r["overall"]["tp"] == 1


def test_gate_fails_on_dropped_findings():
    rep = sb.evaluate([], [], dropped=3)
    ok, fails, _ = sb.gate(rep, {"production_rules": []})
    assert not ok and "3 finding(s)" in fails[0]


# ------------------------------------------------------------- label parsing
@pytest.mark.parametrize("rec,msg", [
    ({"id": "a", "path": "python/a.py", "line": 1, "rule_id": "RSA_KEYGEN", "expected": True}, "missing"),
    ({"id": "a", "path": "python/a.py", "line": 1, "rule_id": "NOPE", "expected": True, "evidence": "call"}, "unknown rule_id"),
    ({"id": "a", "path": "python/a.py", "line": 1, "rule_id": "RSA_KEYGEN", "expected": True, "evidence": "comment"}, "not valid"),
    ({"id": "a", "path": "python/a.py", "line": 1, "rule_id": "*", "expected": True, "evidence": "call"}, "concrete rule_id"),
    ({"id": "a", "path": "python/a.py", "line": 5, "end_line": 2, "rule_id": "X509", "expected": True, "evidence": "call"}, "bad span"),
    ({"id": "a", "path": "../x.py", "line": 1, "rule_id": "X509", "expected": True, "evidence": "call"}, "relative"),
    ({"id": "a", "path": "cobol/a.cbl", "line": 1, "rule_id": "X509", "expected": True, "evidence": "call"}, "top-level"),
    ({"id": "a", "path": "python/a.py", "line": 1, "rule_id": "X509", "expected": "yes", "evidence": "call"}, "expected must be"),
    ({"id": "a", "path": "python/a.py", "line": 1, "rule_id": "X509", "expected": True, "evidence": "call", "colour": 1}, "unknown fields"),
    ({"id": "a", "path": "python/a.py", "line": 1, "rule_id": "X509", "expected": True, "evidence": "call", "accept_rules": ["ZZ"]}, "accept rule"),
])
def test_parse_label_rejects(rec, msg):
    with pytest.raises(sb.LabelError, match=msg):
        sb.parse_label(rec)


def _mini_corpus(tmp_path, labels, files):
    for rel, text in files.items():
        p = tmp_path / "files" / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    (tmp_path / "labels.jsonl").write_text("".join(json.dumps(l) + "\n" for l in labels))
    return str(tmp_path)


def test_load_labels_anchor_drift_duplicate_ids_and_fix_lines(tmp_path):
    files = {"python/a.py": "import os\nkey = rsa.generate_private_key()\n"}
    good = {"id": "a", "path": "python/a.py", "line": 2, "rule_id": "RSA_KEYGEN", "expected": True, "evidence": "call", "anchor": "rsa.generate"}
    c = _mini_corpus(tmp_path, [good], files)
    assert len(sb.load_labels(c)) == 1
    drifted = dict(good, line=1)
    c = _mini_corpus(tmp_path, [drifted, dict(good, id="a")], files)
    with pytest.raises(sb.LabelError) as e:
        sb.load_labels(c)
    assert "line drift" in str(e.value) and "duplicate id a" in str(e.value)
    c = _mini_corpus(tmp_path, [drifted], files)
    assert sb.fix_lines(c) == (1, [])
    assert sb.load_labels(c)[0]["line"] == 2
    c = _mini_corpus(tmp_path, [dict(good, path="python/missing.py")], files)
    with pytest.raises(sb.LabelError, match="file not found"):
        sb.load_labels(c)


# ------------------------------------------------------------- gate
def _report(prec_tp_fp, detected):
    labels, findings, n = [], [], 0
    for rule, (tp, fp) in prec_tp_fp.items():
        for _ in range(tp):
            n += 1
            labels.append(lab(f"{rule}-{n}", n, rule, True, "call"))
            findings.append(fnd(rule, n))
        for _ in range(fp):
            n += 1
            findings.append(fnd(rule, n))
    r = sb.evaluate(labels, findings)
    r["corpus_digest"] = "d"
    return r


def test_gate_precision_threshold_pass_and_fail():
    rep = _report({"X509": (19, 1), "ECDSA": (9, 1)}, None)        # 0.95 and 0.90
    ok, fails, _ = sb.gate(rep, {"production_rules": ["X509"], "precision_threshold": 0.95})
    assert ok and not fails
    ok, fails, _ = sb.gate(rep, {"production_rules": ["X509", "ECDSA"], "precision_threshold": 0.95})
    assert not ok and fails[0].startswith("ECDSA: precision 0.9000 < 0.95")
    ok, _, _ = sb.gate(rep, {"production_rules": ["ECDSA"], "precision_threshold": 0.95, "rule_thresholds": {"ECDSA": 0.9}})
    assert ok


def test_gate_production_rule_without_findings_fails():
    rep = _report({"X509": (3, 0)}, None)
    ok, fails, _ = sb.gate(rep, {"production_rules": ["DSA_DH"]})
    assert not ok and "precision undefined" in fails[0]


def test_gate_recall_regression_is_label_level():
    base = {"corpus_digest": "d", "detected": {"X509": ["X509-1", "X509-2"]}}
    rep = _report({"X509": (1, 0)}, None)                         # detects X509-1 only
    ok, fails, _ = sb.gate(rep, {"production_rules": []}, base, label_ids=["X509-1", "X509-2"])
    assert not ok and "X509-2" in fails[0]
    # the missed label was removed from the corpus: not a regression, only a note
    ok, fails, notes = sb.gate(rep, {"production_rules": []}, base, label_ids=["X509-1"])
    assert ok and any("no longer in corpus" in n for n in notes)
    # adding new positives the scanner misses never trips the gate
    base2 = {"corpus_digest": "other", "detected": {"X509": ["X509-1"]}}
    ok, _, notes = sb.gate(rep, {}, base2, label_ids=["X509-1", "X509-2", "new-1"])
    assert ok and any("corpus changed" in n for n in notes)
    ok, _, _ = sb.gate(rep, {"recall_regression": False}, base, label_ids=["X509-1", "X509-2"])
    assert ok


def test_cli_gate_exit_codes(tmp_path, monkeypatch):
    files = {"python/a.py": "x = 1\nkey = load()\n"}
    labels = [{"id": "p", "path": "python/a.py", "line": 2, "rule_id": "X509", "expected": True, "evidence": "call"}]
    c = _mini_corpus(tmp_path, labels, files)
    cfg = tmp_path / "gate.json"
    base = tmp_path / "base.json"
    cfg.write_text(json.dumps({"production_rules": ["X509"], "baseline": str(base)}))
    scanner = "tests.test_scanner_bench:fake_scanner"
    monkeypatch.syspath_prepend(ROOT)
    assert sb.main(["--corpus", c, "--scanner", scanner, "--config", str(cfg), "--write-baseline"]) == 0
    assert json.load(open(base))["detected"]["X509"] == ["p"]
    assert sb.main(["--corpus", c, "--scanner", scanner, "--config", str(cfg), "--gate"]) == 0
    assert sb.main(["--corpus", c, "--scanner", "tests.test_scanner_bench:empty_scanner", "--config", str(cfg), "--gate"]) == 1
    (tmp_path / "labels.jsonl").write_text('{"id": "bad"}\n')
    assert sb.main(["--corpus", c, "--scanner", scanner, "--config", str(cfg)]) == 2


def fake_scanner(root):
    return [{"rule": "X509", "file": "python/a.py", "line": 2}]


def empty_scanner(root):
    return {"findings": []}


# ------------------------------------------------------------- the real corpus
def test_corpus_labels_valid_and_cover_every_rule_and_language():
    labels = sb.load_labels(CORPUS)
    pos = [l for l in labels if l["expected"] is True]
    neg = [l for l in labels if l["expected"] is False]
    for rule in sb.RULE_IDS:
        assert sum(l["rule_id"] == rule for l in pos) >= 5, rule
    for lang in ("python", "go", "rust", "typescript", "java", "config"):
        assert any(l["language"] == lang for l in pos), lang
    for lang in ("python", "go", "rust", "typescript", "java"):
        assert sum(l["language"] == lang for l in neg) >= 10, lang
    for ev in sb.POSITIVE_EVIDENCE:
        assert any(l["evidence"] == ev for l in pos), ev


def test_corpus_labels_match_json_schema():
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.load(open(os.path.join(CORPUS, "labels.schema.json")))
    jsonschema.Draft202012Validator.check_schema(schema)
    v = jsonschema.Draft202012Validator(schema)
    for n, line in enumerate(open(os.path.join(CORPUS, "labels.jsonl")), 1):
        errs = list(v.iter_errors(json.loads(line)))
        assert not errs, f"labels.jsonl:{n}: {errs[0].message}"
    assert list(v.iter_errors({"id": "x", "path": "python/a.py", "line": 1, "rule_id": "*", "expected": True, "evidence": "call"}))


def test_corpus_python_files_parse():
    """A syntax error would make the AST pass silently return nothing."""
    files = os.path.join(CORPUS, "files")
    for base, _d, fs in os.walk(files):
        for fn in fs:
            if fn.endswith(".py"):
                ast.parse(open(os.path.join(base, fn), encoding="utf-8").read())


def test_corpus_holds_no_private_keys():
    files = os.path.join(CORPUS, "files")
    for base, _d, fs in os.walk(files):
        for fn in fs:
            assert "PRIVATE KEY-----" not in open(os.path.join(base, fn), encoding="utf-8", errors="ignore").read(), fn


def test_committed_baseline_gate_passes_on_current_scanner():
    """CI gate: today's scanner against the committed baseline (no recall regression,
    production rules at threshold) and the baseline matches the corpus."""
    cfg = sb.load_gate_config(GATE_CFG)
    baseline = json.load(open(os.path.join(ROOT, cfg["baseline"])))
    rep = sb.bench(CORPUS)
    assert baseline["corpus_digest"] == rep["corpus_digest"], "corpus changed: regenerate with `aegis bench-scanner --write-baseline`"
    pos_ids = [l["id"] for l in sb.load_labels(CORPUS) if l["expected"] is True]
    ok, failures, _ = sb.gate(rep, cfg, baseline, pos_ids)
    assert ok, failures


def test_report_is_deterministic():
    a, b = sb.bench(CORPUS), sb.bench(CORPUS)
    assert json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)
    assert "root" not in a and not any(os.path.isabs(f["path"]) for f in a["false_positives"])


def test_heldout_corpus_is_valid_and_keyless():
    import pathlib
    from aegis.scanner_bench import load_labels
    root = pathlib.Path(__file__).parent.parent / "bench" / "scanner-heldout"
    labels = load_labels(str(root))
    assert sum(1 for x in labels if x["expected"] is True) >= 300
    assert not [p for p in (root / "files").rglob("*") if p.is_file() and b"PRIVATE KEY" in p.read_bytes()]
