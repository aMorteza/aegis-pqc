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
