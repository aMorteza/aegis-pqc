"""tools/run_card.py: the six-part run card is built only from the run's own signed artifacts."""
import importlib.util
import json
import shutil
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SHIP = ROOT / "docs/demo/airlock-hold-policy/attestation-wi-8844c294.json"
_spec = importlib.util.spec_from_file_location("run_card", ROOT / "tools/run_card.py")
run_card = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(run_card)


@pytest.fixture
def ship_dir(tmp_path):
    shutil.copy(SHIP, tmp_path / SHIP.name)
    return tmp_path


@pytest.fixture
def scan_dir(tmp_path):
    record = json.loads(SHIP.read_text())
    bundle = {k: v for k, v in record["bundle"].items() if k in (
        "bundle_version", "tool", "tool_version", "merkle_tree", "merkle_root", "leaf_count", "plan_hash",
        "inventory_hash", "signature")}
    bundle.update(bundle_version="1.0", mutation_gate=None,
                  verdict="INVENTORY-ONLY - no migration executed, nothing to ship")
    (tmp_path / "attestation-bundle.json").write_text(json.dumps(bundle))
    (tmp_path / "inventory.json").write_text(json.dumps(record["inventory"]))
    (tmp_path / "migration-plan.json").write_text(json.dumps(record["plan"]))
    (tmp_path / "REPORT.md").write_text("Repo: `https://github.com/example/svc @ abc1234`  |  Files scanned: 1\n")
    return tmp_path


def test_ship_card_has_six_sections_and_real_gate_output(ship_dir):
    md = run_card.build(str(ship_dir), "Airlock")
    for n, title in enumerate(["Agent provenance", "Risk and hybrid design", "Mutation gate",
                               "Signed attestation bundle", "CycloneDX CBOM", "Human review"], 1):
        assert f"## {n}. {title}" in md
    assert md.startswith("> Shared privately with Airlock. Not published.")
    assert "**PASSED 14/14**" in md
    for op in ("accept-all", "drop-pqc-sign", "pin-mode", "skip-length-check", "strip-pqc-verify"):
        assert f"{op}: " in md and f"`{op}`" in md
    assert "downgrade-strip-ml-dsa-verify" not in md  # only operators the run actually injected
    assert "claude-opus-5-5 via mcp-agent" in md
    assert "signature 64 B → 3,389 B" in md
    assert "--any-verdict" not in md  # a SHIP bundle verifies without it


def test_v1_helper_run_does_not_claim_domain_separation(ship_dir):
    md = run_card.build(str(ship_dir), "Airlock")  # airlock ran helper v1 (AEGIS-HYBRID-1, bare payload)
    assert "domain-separated" not in md


def test_scan_card_says_no_model_no_gate_and_any_verdict(scan_dir):
    md = run_card.build(str(scan_dir), "Example", verifier_ref="9d42588")
    assert "No model was used and no code was changed" in md
    assert "Not run: a scan executes no migration" in md
    assert "--any-verdict" in md and "/9d42588/tools/aegis-verify.py" in md
    assert "`https://github.com/example/svc @ abc1234`" in md
    cbom = json.loads((scan_dir / "cbom.json").read_text())
    assert cbom["bomFormat"] == "CycloneDX" and cbom["components"]


def test_sign_off_is_pending_unless_reviewed(scan_dir):
    assert "**Pending:** not yet reviewed" in run_card.build(str(scan_dir), "Example", reviewer="Rick Glenn")
    md = run_card.build(str(scan_dir), "Example", reviewer="Rick Glenn", reviewed=True, date="2026-12-13")
    assert "Reviewed by **Rick Glenn** on 2026-12-13" in md and "Pending" not in md
    with pytest.raises(SystemExit):
        run_card.main([str(scan_dir), "--company", "Example", "--reviewed"])


def test_unpublished_fingerprint_is_flagged(scan_dir):
    assert "not yet published anywhere independent" in run_card.build(str(scan_dir), "Example")
    md = run_card.build(str(scan_dir), "Example", fingerprint_url="https://example.com/key.txt")
    assert "published at https://example.com/key.txt" in md


def test_index_html_is_noindex_and_escapes(scan_dir):
    run_card.build(str(scan_dir), "<script>x</script>")
    page = (scan_dir / "index.html").read_text()
    assert '<meta name=robots content="noindex, nofollow">' in page
    assert "<script>x" not in page and "&lt;script&gt;x" in page
    for tag in ("ul", "table", "pre"):
        assert page.count(f"<{tag}>") == page.count(f"</{tag}>")


def test_key_establishment_half_moves_to_ml_kem(scan_dir):
    plan = json.loads((scan_dir / "migration-plan.json").read_text())
    plan["steps"] = [{"algorithm": "ECDSA/ECDH", "sites": 2, "risk_axes": ["HNDL", "TNFL"], "priority": "P0"}]
    (scan_dir / "migration-plan.json").write_text(json.dumps(plan))
    md = run_card.build(str(scan_dir), "Example")
    assert "signatures: ECDSA + ML-DSA-65 (FIPS 204); ECDH: hybrid with ML-KEM-768 (FIPS 203)" in md
    assert "1,088 B ML-KEM-768 ciphertext" in md


def test_counts_are_lines_and_automation_scope_is_stated(scan_dir):
    plan = json.loads((scan_dir / "migration-plan.json").read_text())
    plan["steps"] = [{"algorithm": "TLS stack reference", "sites": 9, "risk_axes": ["HNDL"], "priority": "P0"},
                     {"algorithm": "X.509 / ASN.1", "sites": 4, "risk_axes": ["TNFL"], "priority": "P0"},
                     {"algorithm": "Ed25519", "sites": 2, "risk_axes": ["TNFL"], "priority": "P1"}]
    (scan_dir / "migration-plan.json").write_text(json.dumps(plan))
    md = run_card.build(str(scan_dir), "Example")
    assert "| Matching lines |" in md and "| Sites |" not in md
    assert "not distinct call sites" in md
    assert "Ed25519 via pyca/cryptography (Python)" in md
    assert "**Plan only (a person migrates these):** TLS stack reference, X.509 / ASN.1." in md
    assert "**Public API:** for the rows Aegis migrates automatically" in md


def test_notes_render_in_section_two(scan_dir):
    md = run_card.build(str(scan_dir), "Example", notes=["Needs a <spec> change first."])
    sec2 = md.split("## 2.")[1].split("## 3.")[0]
    assert "**Note:** Needs a <spec> change first." in sec2
    assert "&lt;spec&gt;" in (scan_dir / "index.html").read_text()


def _kex_scan(scan_dir):
    plan = json.loads((scan_dir / "migration-plan.json").read_text())
    plan["steps"] = [{"algorithm": "ECDSA/ECDH", "sites": 7, "risk_axes": ["HNDL", "TNFL"], "priority": "P0"},
                     {"algorithm": "X25519/ECDH", "sites": 6, "risk_axes": ["HNDL"], "priority": "P0"},
                     {"algorithm": "Ed25519", "sites": 5, "risk_axes": ["TNFL"], "priority": "P1"}]
    (scan_dir / "migration-plan.json").write_text(json.dumps(plan))


def test_reviewer_kex_correction_replaces_signature_design(scan_dir):
    _kex_scan(scan_dir)
    md = run_card.build(str(scan_dir), "Example", kex=("Ed25519", "ECDSA"),
                        plan_only="It uses pycryptodome and coincurve.")
    sec2 = md.split("## 2.")[1].split("## 3.")[0]
    assert "ML-DSA" not in sec2 and "TNFL:" not in sec2 and "domain-separated" not in sec2
    assert "HNDL (reviewer; signed plan: TNFL)" in sec2
    assert "**Reviewer correction:**" in sec2 and "signed bundle is unchanged" in sec2
    assert "migrates automatically today" not in sec2 and "accept-both" not in sec2
    assert "**Plan only (a person migrates these):** every row. It uses pycryptodome and coincurve." in sec2
    assert "1,184 B ML-KEM-768 public key" in sec2


def test_without_correction_rows_keep_signed_plan(scan_dir):
    _kex_scan(scan_dir)
    md = run_card.build(str(scan_dir), "Example")
    assert "Ed25519 + ML-DSA-65 (FIPS 204)" in md and "Reviewer correction" not in md


def test_target_override_and_signature_only_correction(scan_dir):
    _kex_scan(scan_dir)
    md = run_card.build(str(scan_dir), "Example", sig_only=("ECDSA",),
                        targets={"Ed25519": ("ML-DSA-65 access keys, already supported", "signature 64 B → 3,309 B"),
                                 "ECDSA": ("ML-DSA-65 access keys", "—")},
                        plan_only="Nothing to migrate.")
    sec2 = md.split("## 2.")[1].split("## 3.")[0]
    assert "| ML-DSA-65 access keys, already supported | signature 64 B → 3,309 B |" in sec2 and "| After |" in sec2
    assert "TNFL (reviewer; signed plan: HNDL/TNFL)" in sec2 and "ML-KEM-768 (FIPS 203); ECDH" not in sec2
    assert "Both halves must verify" not in sec2 and "domain-separated" not in sec2
    assert "trust-now-forge-later" in sec2
    assert "**Reviewer correction:**" in sec2 and "see the reviewer correction below" in sec2
    sec5 = md.split("## 5.")[1]
    assert "ML-DSA-65 access keys, already supported (reviewer correction" in sec5


def test_scanner_key_agreement_rows_get_ml_kem_design(scan_dir):
    # The scanner names Ed25519/ECDSA-curve code that only does ECDH "Ed25519/ECDH" with an HNDL-only step.
    plan = json.loads((scan_dir / "migration-plan.json").read_text())
    plan["steps"] = [{"algorithm": "Ed25519/ECDH", "sites": 4, "risk_axes": ["HNDL"], "priority": "P0"}]
    (scan_dir / "migration-plan.json").write_text(json.dumps(plan))
    sec2 = run_card.build(str(scan_dir), "Example").split("## 2.")[1].split("## 3.")[0]
    assert "ML-KEM-768 (FIPS 203)" in sec2 and "1,184 B ML-KEM-768 public key" in sec2
    assert "ML-DSA" not in sec2 and "Reviewer correction" not in sec2 and "reviewer;" not in sec2
    assert "migrates automatically today" not in sec2
