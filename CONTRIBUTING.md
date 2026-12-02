# Contributing to Aegis-PQC

Thanks for helping move software to post-quantum cryptography. Bug reports,
false-positive reports, new detection rules and new migration patterns are all welcome.

## Development setup

```bash
git clone https://github.com/exocognosis/aegis-pqc && cd aegis-pqc
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements.txt && pip install -e .
python -m pytest -q                       # unit + adversarial trust-model tests
(cd rust/aegis-migrate && cargo test)     # Rust scanner
```

The Go and Rust migration patterns need `go` and `cargo` on your PATH.
Tests use a temporary `AEGIS_HOME`, so they never touch your real keys.

## Good first contributions

- **False positives / negatives:** open an issue with a minimal snippet and the expected result.
- **Detection rules:** `aegis/rules.py` (regex) and `aegis/ast_scan.py` (Python AST). Add a test in `tests/`.
- **Migration patterns:** a pattern is a refactorer (`aegis/refactor*.py`), a code template
  (`aegis/*_template.py`), generated tests and mutants (`aegis/mutate_run.py`). The mutation
  gate must kill 100% of mutants on your reference example in `examples/`.

## Ground rules

- Use only standardized algorithms (FIPS 203/204/205 and established hybrids). No new primitives.
- Changes to signing, verification, Merkle or key handling need a negative test in
  `tests/test_trust.py` showing the attack you are preventing fails.
- Keep pull requests focused; describe what you verified and how.
- **Contributor License Agreement:** Aegis-PQC is source-available under the
  [Business Source License 1.1](LICENSE), and the maintainers offer commercial licenses.
  Code contributions to the engine therefore require a signed CLA before merge; you'll be
  asked to sign when you open your first pull request. Issues, false-positive reports and
  discussions need no CLA.
- Contributions to `tools/aegis-verify.py` and `docs/ATTESTATION-FORMAT.md` are licensed
  under the [Apache License 2.0](LICENSE-APACHE-2.0).
- Follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Reporting security issues

Do not open public issues for vulnerabilities. See [SECURITY.md](SECURITY.md).
