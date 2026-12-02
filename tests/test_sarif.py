import json
import os

from aegis.cli import main
from aegis.findings import is_confirmed
from aegis.rules import RULES
from aegis.sarif import to_sarif
from aegis.scanner import scan_path

SAMPLE = os.path.join(os.path.dirname(__file__), "..", "examples", "vuln-sample")


def test_sarif_shape_levels_and_fingerprints():
    inv = scan_path(SAMPLE)
    s = to_sarif(inv)
    assert s["version"] == "2.1.0" and len(s["runs"]) == 1
    run = s["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert [r["id"] for r in rules] == [r[0] for r in RULES]
    assert len(run["results"]) == len(inv["findings"]) > 0
    for f, r in zip(inv["findings"], run["results"]):
        assert r["ruleId"] == f["rule"] and rules[r["ruleIndex"]]["id"] == f["rule"]
        assert r["partialFingerprints"]["aegisFindingId/v1"] == f["id"]
        loc = r["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] == f["file"] and not os.path.isabs(f["file"])
        assert loc["region"]["startLine"] >= 1
        expected = ("note" if not is_confirmed(f) or "test" in f.get("context_flags", ())
                    else "error" if f["severity"] >= 8 else "warning")
        assert r["level"] == expected
    for r in rules:
        assert 0 < float(r["properties"]["security-severity"]) <= 10


def test_scan_writes_sarif(tmp_path, aegis_home):
    assert main(["scan", SAMPLE, "--out", str(tmp_path)]) == 0
    s = json.loads((tmp_path / "aegis.sarif").read_text())
    assert s["runs"][0]["tool"]["driver"]["name"] == "Aegis-PQC"
