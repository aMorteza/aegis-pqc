# Verify an Aegis bundle with zero Aegis dependencies

`tools/aegis-verify.py` is one file (Apache-2.0). It imports only the Python standard library and `pqcrypto`
(ML-DSA-65); `cryptography` is needed only for the `reanchor-artifact` subcommand. No Aegis install, no network.

## 1. Get the verifier and one dependency

```bash
python3 -m venv /tmp/aegis-verify && /tmp/aegis-verify/bin/pip install pqcrypto
curl -fsSLO https://raw.githubusercontent.com/exocognosis/aegis-pqc/main/tools/aegis-verify.py   # or copy the file
```

## 2. Pin the signer (out of band)

A key embedded in a bundle proves nothing about who signed it, so nothing verifies without a pinned fingerprint
(SHA3-256 of the raw ML-DSA-65 public key, hex).

- **Publisher:** create the bundle key once with `python -m aegis keygen bundle`, print its fingerprint with
  `python -m aegis keygen --show`, and publish it through a channel the verifier already trusts (the pilot
  agreement, a signed release note, the repository's security policy). Never send it inside a bundle.
- **Verifier:** pass it with `--trust <fingerprint>` (repeatable) or `AEGIS_TRUSTED_KEYS=fp1,fp2`.
- **Pilot runs:** also pin the scope with `--require-scope <scope sha3>` (printed in `docs/PILOT-SCOPE.md`), so only a
  format 1.2 or 1.3 bundle signed under exactly that scope, and not overridden, verifies.

## 3. Verify

```bash
/tmp/aegis-verify/bin/python -I aegis-verify.py bundle .aegis/attestations/<work_item>.json --trust <fingerprint> --require-scope <scope sha3>
```

Exit code 0 = verified, 1 = failed, 2 = usage. The verifier prints every check as JSON, then `VERIFIED` or `FAILED`.

## Known-good and known-bad examples (this directory)

Signed by a throwaway key whose private half was discarded; regenerate with `python tools/make-verify-examples.py`.

- Trusted signer: `58a836b293aed79aa0437f12d5377ab7911f9f70090db8766c2b126e4daaa176` (`trusted-signer.txt`)
- Scope the good bundle was signed under: `9bd27be5e842334a1e3a7ceed637c5d977f4f7ee6909860ed332c0f1fa1661fc` (`scope-sha3.txt`, the qualification scope)

| File | Expected | Failing check |
|---|---|---|
| `good/aegis-run.json` | VERIFIED (exit 0) | - |
| `good/baseline-failures-1.4.json` | FAILED (exit 1) by default; VERIFIED with `--max-baseline-failures 1` | `policy_baseline_failures` (format 1.4: one test already failed before the patch and was tolerated; the relying party must opt in) |
| `bad/edited-signed-field.json` | FAILED (exit 1) | `ml_dsa_65_signature_over_bundle` (one mutation-gate count edited) |
| `bad/edited-inventory.json` | FAILED (exit 1) | `inventory_hash_matches` (one finding's line edited in the run record) |
| `bad/edited-scope-document.json` | FAILED (exit 1) | `scope_hash_matches` (the scope document no longer matches the signed scope hash) |
| `bad/unpinned-signer.json` | FAILED (exit 1) | `signer_pinned` (correctly signed, by a key nobody pinned) |

`good/baseline-failures-1.4.json` has its own signer and scope (a separate throwaway key, the current qualification
scope; regenerate only it with `python tools/make-verify-examples.py --only baseline-failures-1.4`):

- Signer: `ea771a3c2893ffce846ab5fb8e710c805581251aa3f191ee3e6ba63e983ce2b2` (`good/baseline-failures-1.4.trusted-signer.txt`)
- Scope: `17b74548ade30363432f9ccd3b297b66c3c76ebf73e5631d8a777a78cfb65fc4` (`good/baseline-failures-1.4.scope-sha3.txt`)

Also FAILED: `good/aegis-run.json` with any other `--trust` value, or with `--require-scope` set to a different scope
hash.

```bash
cd examples/verify
python3 -I ../../tools/aegis-verify.py bundle good/aegis-run.json --trust $(cat trusted-signer.txt) --require-scope $(cat scope-sha3.txt)
python3 -I ../../tools/aegis-verify.py bundle bad/unpinned-signer.json --trust $(cat trusted-signer.txt)    # FAILED
python3 -I ../../tools/aegis-verify.py bundle good/baseline-failures-1.4.json --trust $(cat good/baseline-failures-1.4.trusted-signer.txt) --max-baseline-failures 1
```

A pure-Rust verifier for the same format (no Python at all) lives in the separate `aegis-attest` repository.
