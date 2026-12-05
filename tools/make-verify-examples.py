#!/usr/bin/env python3
"""Regenerate examples/verify/: known-good and known-bad bundles for tools/aegis-verify.py.

Runs the recorded reference model (no network, no model call) on the `webhook` qualification fixture with a fresh,
throwaway bundle key in a temporary AEGIS_HOME, keeps the signed run record, and derives the known-bad variants. A
second run with a second throwaway key gives a correctly signed bundle from an unpinned signer. A third run, under the
first key, adds one test that already fails before any change and tolerates it (--max-baseline-failures 1): a signed
format 1.4 bundle. The private keys are discarded; only their public fingerprints are written.

    python tools/make-verify-examples.py            # from the repository root
"""
import copy
import json
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "examples", "verify")
sys.path[:0] = [ROOT, os.path.join(ROOT, "tests")]


def signed_run(home: str) -> tuple[dict, str]:
    os.environ["AEGIS_HOME"] = home
    from aegis import signing
    fp = signing.keygen()
    import test_qualify as tq
    from aegis.inference.adapters import RecordedPort
    from aegis.qualify import DEFAULT_FIXTURES, qualify
    from aegis.remediate.orchestrator import Budgets
    from aegis.sandbox import SandboxRunner
    with tempfile.TemporaryDirectory() as out:
        rep = qualify(lambda n: RecordedPort(tq.reference_script(n), model="reference"),
                      [("webhook", os.path.join(DEFAULT_FIXTURES, "webhook", "before"))], out,
                      SandboxRunner(backend="none"), Budgets(patch_attempts=2, test_attempts=1), allow_unsandboxed=True)
        assert rep["fixtures_correct"] == 1, rep
        att = os.path.join(out, "webhook", "tree", ".aegis", "attestations")
        (name,) = os.listdir(att)
        with open(os.path.join(att, name), encoding="utf-8") as f:
            return json.load(f), fp


KNOWN_BROKEN = 'def test_already_broken():\n    assert False, "fails before any change"\n'


def baseline_failure_run() -> dict:
    """Under the key signed_run just created: the webhook fixture plus one test that already fails, tolerated."""
    import test_qualify as tq
    from aegis import scope as scopes
    from aegis.inference.adapters import RecordedPort
    from aegis.qualify import DEFAULT_FIXTURES
    from aegis.remediate.orchestrator import Budgets, Orchestrator
    from aegis.sandbox import SandboxRunner
    with tempfile.TemporaryDirectory() as td:
        src = os.path.join(td, "webhook")
        shutil.copytree(os.path.join(DEFAULT_FIXTURES, "webhook", "before"), src)
        with open(os.path.join(src, "tests", "test_already_broken.py"), "w") as f:
            f.write(KNOWN_BROKEN)
        rec = Orchestrator(RecordedPort(tq.reference_script("webhook"), model="reference"), SandboxRunner(backend="none"),
                           Budgets(patch_attempts=2, test_attempts=1), allow_unsandboxed=True,
                           scope=scopes.load(scopes.QUALIFICATION_SCOPE), max_baseline_failures=1).run(
            src, os.path.join(td, "out"))
        assert rec["items"][0]["verdict"] == "SHIP", rec["items"][0]["verdict"]
        att = os.path.join(td, "out", "tree", ".aegis", "attestations")
        (name,) = os.listdir(att)
        with open(os.path.join(att, name), encoding="utf-8") as f:
            return json.load(f)


def write(rel: str, obj) -> None:
    p = os.path.join(OUT, rel)
    os.makedirs(os.path.dirname(p), exist_ok=True)
    with open(p, "w", encoding="utf-8") as f:
        json.dump(obj, f, indent=1, sort_keys=True)
        f.write("\n")


def main() -> int:
    with tempfile.TemporaryDirectory() as h1, tempfile.TemporaryDirectory() as h2:
        good, fp = signed_run(h1)
        good14 = baseline_failure_run()
        for m in [m for m in list(sys.modules) if m == "aegis" or m.startswith("aegis.")]:
            del sys.modules[m]  # fresh key paths for the second signer
        other, other_fp = signed_run(h2)
    assert good["bundle"]["verdict"] == "SHIP" and good["bundle"]["bundle_version"] == "1.3"
    if os.path.isdir(OUT):
        for sub in ("good", "bad"):
            shutil.rmtree(os.path.join(OUT, sub), ignore_errors=True)
    assert good14["bundle"]["bundle_version"] == "1.4" and good14["bundle"]["baseline_failures"]["count"] == 1
    write("good/aegis-run.json", good)
    write("good/baseline-failures-1.4.json", good14)  # VERIFIED only with --max-baseline-failures 1 or more

    b = copy.deepcopy(good)  # any edited signed field breaks the ML-DSA-65 signature
    b["bundle"]["mutation_gate"]["killed"] = b["bundle"]["mutation_gate"]["killed"] - 1
    write("bad/edited-signed-field.json", b)

    b = copy.deepcopy(good)  # the signature is intact, but the recomputed inventory hash no longer matches
    b["inventory"]["findings"][0]["line"] += 1
    write("bad/edited-inventory.json", b)

    b = copy.deepcopy(good)  # the scope document no longer hashes to the signed scope hash
    b["scope_document"]["max_files_per_item"] += 1
    write("bad/edited-scope-document.json", b)

    write("bad/unpinned-signer.json", other)  # correctly signed, by a key nobody pinned

    with open(os.path.join(OUT, "trusted-signer.txt"), "w") as f:
        f.write(fp + "\n")
    with open(os.path.join(OUT, "scope-sha3.txt"), "w") as f:
        f.write(good["bundle"]["eligibility"]["scope"]["sha3"] + "\n")
    print(f"examples/verify regenerated; trusted signer {fp}; unpinned signer {other_fp}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
