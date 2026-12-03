"""The published scanner numbers (bench/measurements.json, docs/MEASUREMENTS.md) match a fresh bench run (P2 item 9).
The remediation half is re-derived in CI by `python tools/measure.py --check` (it replays all 10 fixtures)."""
import json
from pathlib import Path

from aegis.scanner_bench import bench

ROOT = Path(__file__).parent.parent


def test_published_scanner_numbers_are_current():
    m = json.loads((ROOT / "bench" / "measurements.json").read_text())
    corpus = str(ROOT / "bench" / "scanner-corpus")
    for view, spec in (("inventory", "aegis.scanner:scan_path"), ("confirmed", "aegis.scanner:scan_confirmed")):
        o = bench(corpus, spec)["overall"]
        assert {k: o[k] for k in ("findings", "tp", "fp", "fn", "precision", "recall")} == \
            {k: m["scanner"][view]["overall"][k] for k in ("findings", "tp", "fp", "fn", "precision", "recall")}, view


def test_published_remediation_numbers_meet_the_bar():
    r = json.loads((ROOT / "bench" / "measurements.json").read_text())["remediation"]
    for key in ("score", "templates_green"):  # the bar is "all of them", whatever the fixture count
        got, n = map(int, r[key].split("/"))
        assert got == n >= 10, (key, r[key])
    killed, total = map(int, r["mutants_killed"].split("/"))
    assert killed == total > 0


def test_markdown_is_rendered_from_the_json():
    import importlib.util
    spec = importlib.util.spec_from_file_location("measure", ROOT / "tools" / "measure.py")
    mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)
    m = json.loads((ROOT / "bench" / "measurements.json").read_text())
    assert mod.render(m) == (ROOT / "docs" / "MEASUREMENTS.md").read_text()
