# Evaluation report: {{PARTNER}} / {{REPOSITORY}}

<!-- Template. Fill every {{FIELD}} from the run record (`remediation-run.json`) and the bundles; do not edit numbers by hand. -->

| | |
|---|---|
| Evaluation window | {{START}} to {{END}} |
| Scope | `{{scope.id}}` version `{{scope.version}}`, hash `{{scope.sha3}}` (must equal the hash in [PILOT-SCOPE.md](PILOT-SCOPE.md)) |
| Scope override | {{none, or each override reason verbatim and the items it covered}} |
| Engine | aegis-pqc {{tool_version}} |
| Model | {{provider}} / {{model_requested}} (answered: {{model_answered}}); qualification: {{pass rate from `aegis qualify`}} |
| Repository state | `{{subject.repo}}` at `{{subject.base.git_commit}}` |

## 1. Inventory summary

- Files scanned {{files_scanned}}, lines {{lines_scanned}}, findings {{finding_count}} (HNDL {{hndl_exposures}}, TNFL {{tnfl_exposures}}, long-lived TNFL {{tnfl_long_lived}}).
- By algorithm: {{by_algorithm}}.
- Disposition of every finding (the columns add up to {{finding_count}}; the IDs are in `finding_ids` in the run record):

| Disposition | Count | Note |
|---|---|---|
| In a work item that shipped | | |
| In a work item that HOLDs | | reasons in section 3 |
| Unplanned: no remediation policy for the rule | | inventoried and ranked only |
| Unplanned: test file | | |
| Unplanned: mention in a comment or docstring | | |

## 2. Ranked channels

The top channels from the plan (HNDL and TNFL exposure, horizon), with the work items that address them.

| Rank | Channel / algorithm | Sites | HNDL / TNFL | Replacement | Work items | Status |
|---|---|---|---|---|---|---|
| 1 | | | | | | |

## 3. Work items

| Work item | Policy (hash) | Directory | Findings (IDs) | Attempts | Verdict / HOLD reason |
|---|---|---|---|---|---|
| | | | | | |

## 4. Pull requests

| PR | Work item | Files changed | New dependencies | New tests | Mutants killed / total (equivalent) | Reviewer |
|---|---|---|---|---|---|---|
| | | | | | | |

## 5. Bundles

| Work item | Bundle version | Merkle root | Signer fingerprint | Verdict | Record path in PR |
|---|---|---|---|---|---|
| | 1.3 | | | SHIP | `.aegis/attestations/{{work_item}}.json` |

## 6. Verification results

Commands run by {{VERIFIER (engineer running the verification)}} on {{DATE}}:

```
python3 tools/aegis-verify.py bundle .aegis/attestations/<work_item>.json --trust <signer fingerprint>
```

| Work item | Python verifier | `aegis-attest` (Rust) | policy hash | scope hash | scope override | Tests re-run on PR branch |
|---|---|---|---|---|---|---|
| | VERIFIED / FAILED | | matches | matches | no | pass |

## 7. Residual risk

- **Not migrated (out of scope):** {{count}} findings: {{rules}}. These remain quantum-vulnerable; see the ranked channels for exposure.
- **HOLD items:** {{count}}, each with its reason and the human action needed.
- **Equivalent mutants accepted by a human:** {{list with justifications}}.
- **Hybrid, not pure PQC:** classical halves remain until the repository owners retire them; key rotation and re-signing of existing data are not done by Aegis.
- **Deployment:** wire-format and size changes (e.g. signatures grow from 64 B to 3,309 B for ML-DSA-65) need rollout planning across every verifier. Staged items ship at `accept-both` (no PQC protection yet) and advance through the `AEGIS_PQC_SIGNATURE_MODE` modes (`classical`, `accept-both`, `sign-hybrid`, `hybrid-only`) as the signed rollout record in each bundle lists; record here which mode each service runs and the planned date for each step. Cutover items switch at deploy.
- **Scanner limits:** detection is per-line pattern matching plus a Python AST pass. Unusual wrappers or indirect use may be missed; see the inventory's unplanned list.

## 8. Next steps

{{Recommended follow-up items, owners and dates.}}
