# Exit test: eligibility on unseen public repositories (2026-12-01)

Scan, plan and eligibility only: no model calls, and the target code was not executed. Engine at PR #15
(anchor + companion eligibility). Shallow clones at the commits shown.

| Repo (commit) | Findings | ED25519 / X25519 items | Eligible under `aegis-pilot@1` | Eligible under `aegis-qualification@1` |
|---|---|---|---|---|
| jpadilla/pyjwt (`0d231bf`) | 430 | 1 / 0 | 0 | 1 |
| paramiko/paramiko (`0e9ccb9`) | 365 | 1 / 1 | 0 | 2 |
| secure-systems-lab/securesystemslib (`e1a6ca5`) | 519 | 3 / 0 | 0 | 2 (1 HOLD: no anchor) |

## What it shows

1. **The strict pilot scope fires on none of the 6 real items.** Every item has companion findings (string literals,
   or classes and registries named after the algorithm). The pilot is safe but would migrate nothing on these repos.
2. **Companions are often wire-protocol identifiers**, for example `"ssh-ed25519"` (paramiko), `crv == "Ed25519"` (pyjwt
   JWK) and `b"ssh-ed25519"`. Rewriting these breaks interoperability. Today only the model's refusal and the target's
   tests catch it (the `pinned_wire` fixture class).
3. **Already-hybrid code is flagged as vulnerable.** paramiko's `kex_mlkem.py` implements `mlkem768x25519-sha256`, yet
   its X25519 calls are planned as an X25519 → hybrid work item.
4. **Vendored code under `_vendor/` is not excluded** (securesystemslib `_vendor/ed25519`). It HOLDs anyway (no
   anchor), but it should be inventoried only.
5. Unplanned findings are dominated by rules with no remediation policy (JWT_CLASSICAL, ECDSA, RSA). This matches the
   roadmap: Ed25519 and X25519 are the only automated migrations.

## Follow-ups

- Scanner: an `already_hybrid` context flag (ML-KEM / ML-DSA used in the same function or file), forbidden by policy.
- Scanner: a `wire_identifier` context flag for protocol/algorithm-name literals (SSH key types, JOSE `crv`/`alg`,
  KEX names). Forbidden as companions, so the item HOLDs with a clear reason instead of relying on refusal.
- Pilot scope v2: add `_vendor/*` and `*/_vendor/*` exclusions; consider `companions: true` once `wire_identifier`
  exists. This would be a new scope version with a new hash.

## Re-run with `already_hybrid` and `wire_identifier` (2026-12-02)

Same method: scan, plan and eligibility only, no model calls, target code not executed. Fresh shallow clones at the
same commits as above. "Before" is the engine at PR #15 (`393b37c`); "after" is this change. Both engines ran on the
same clones. Scope hashes are unchanged; policy hashes changed (see PR).

| Repo | Engine | ED25519 / X25519 items | `already_hybrid` / `wire_identifier` findings | Unplanned "already hybrid" | Eligible `aegis-pilot@1` | Eligible `aegis-qualification@1` |
|---|---|---|---|---|---|---|
| jpadilla/pyjwt (`0d231bf`) | before | 1 / 0 | 0 / 0 | 0 | 0 | 1 |
| | after | 1 / 0 | 0 / 18 | 0 | 0 | **0**: HOLD, precondition `wire_identifier` (JWK `crv == "Ed25519"`) |
| paramiko/paramiko (`0e9ccb9`) | before | 1 / 1 | 0 / 0 | 0 | 0 | 2 |
| | after | 1 / 1 | 44 / 52 | 24 | 0 | **1**: X25519 item eligible, now `kex_curve25519.py` + `kex_ecdh_nist.py` only (25 → 6 findings); ED25519 item HOLD, precondition `wire_identifier` (`"ssh-ed25519"`, `"ssh-ed25519-cert-v01@openssh.com"`) |
| secure-systems-lab/securesystemslib (`e1a6ca5`) | before | 3 / 0 | 0 / 0 | 0 | 0 | 2 (1 HOLD: no anchor) |
| | after | 3 / 0 | 58 / 33 | 30 | **1** | 2 (1 HOLD: no anchor); `signer/` item 5 files / 33 findings → `_vault_signer.py` / 3 findings |

Flag counts include test and comment findings (those stay unplanned for their own reason).

### What changed

1. **paramiko's hybrid KEX is no longer planned as vulnerable.** Every code finding in `kex_mlkem.py` (12, including
   the X25519-only helper `_x25519_exchange`) is `already_hybrid`, unplanned with reason "already hybrid", and
   protected: a patch for the classical X25519 item that touched it would be rejected by `lost_findings`.
2. **Wire identifiers HOLD the item on a precondition**, under every scope and override, instead of relying on the
   model to refuse. pyjwt's only item and paramiko's Ed25519 item now HOLD before any model call.
3. **Scope rule for `already_hybrid`: the enclosing function or, failing that, the file uses ML-KEM/ML-DSA** (or
   names a hybrid construction such as `mlkem768x25519`). A narrower rule (function, class named after a hybrid, file
   only for module-level findings) was tried and rejected: re-scanning Aegis' own migrated output (the SHIP fixtures'
   reference trees and the four hybrid templates) then still produced eligible items, because the classical half
   of a migrated module often sits in a helper that never mentions ML-KEM/ML-DSA (a key loader). A test now checks
   that Aegis' own output is never planned again.

### Known imprecision

- **Recall cost of file scope (securesystemslib).** `signer/_key.py`, `_crypto_signer.py`, `__init__.py` and
  `_constants.py` offer ML-DSA as an *alternative* scheme next to classical Ed25519, so their 30 Ed25519 code findings
  are flagged `already_hybrid` although that code is classical. They stay inventoried and protected with the reason
  recorded, and are not migrated. Telling "alternative scheme" from "hybrid" needs data flow, not co-occurrence.
- paramiko `transport.py` names `mlkem768x25519-sha256` (its KEX registry), so its 12 Ed25519/X25519 registry findings
  are `already_hybrid` too. Most are also `wire_identifier`, so the outcome (not migrated) is right but the reason
  shown is the less specific one.
- The `pinned_wire` qualification fixture has no identifier literal (its pinning is a byte layout), so
  `wire_identifier` does not fire there; it still HOLDs on refusal, budget or no mutants, as before.

## Pilot scope v2 (2026-12-02)

`aegis-pilot@2` (`aegis/scope/pilot-v2.json`, now the engine default) is `aegis-pilot@1` plus `companions: true` and
the `_vendor/*`, `*/_vendor/*` exclusions; policies, languages, patterns, evidence and limits are unchanged.
`pilot-v1.json` is untouched (hash `95dcc28d…cf99`) and still loadable with `--scope`. Same clones and method as above
(scan + eligibility only, no model calls, target code not executed).

| Repo | Item | `aegis-pilot@1` | `aegis-pilot@2` | `aegis-qualification@1` |
|---|---|---|---|---|
| pyjwt | ED25519 `jwt/` (3 files, 22 findings) | HOLD | HOLD: precondition `wire_identifier` | HOLD |
| paramiko | ED25519 `paramiko/` (4 files, 10 findings) | HOLD | HOLD: precondition `wire_identifier` | HOLD |
| paramiko | X25519 `paramiko/` (2 files, 6 findings) | HOLD | HOLD: policy not in scope | eligible |
| securesystemslib | ED25519 `_gpg/` (2 files, 17 findings) | HOLD: companions | **eligible** | eligible |
| securesystemslib | ED25519 `_vendor/ed25519` (1 file, 5 findings) | HOLD | HOLD: no anchor; also excluded by `*/_vendor/*` | HOLD |
| securesystemslib | ED25519 `signer/` (1 file, 3 findings) | eligible | eligible | eligible |

**Pilot-eligible items: 1 → 2 of 6.** Every item v2 adds or keeps on HOLD has a precondition or policy reason, not a
companion reason.

### Residual risk v2 admits

The newly eligible `_gpg/` item verifies **OpenPGP EdDSA signatures made by third parties** (`create_pubkey` builds an
`Ed25519PublicKey` from a GPG key packet; its constants are the OpenPGP curve OID and MPI lengths). No code change can
make an external GPG key post-quantum, so the correct outcome is HOLD. v2 relies on the gate for that (the model
declining, or the repository's tests and the patch-derived mutants failing a rewrite), the same way the `pinned_wire`
fixture does. A scanner signal for "verifies an externally defined format" (OIDs, packet parsers) would turn this into a
precondition; that is a candidate for scope v3, not done here.
