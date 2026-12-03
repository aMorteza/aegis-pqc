# Scanner evidence, confidence and ranking

How a match becomes a finding, what evidence it carries, and which findings rank. Source of truth:
`aegis/findings.py` (`EVIDENCE`, `FLAGS`, `CONFIDENCE_POINTS`, `CONFIDENCE_THRESHOLD`) and `aegis/rules.py`
(`RULES`, `RULE_IMPORTS`). A test fails if this page and the table in code drift.

## Detection: one finding per line, chosen from code first

Each line is lexed into code, comment and string characters (Python via `tokenize`/`ast`; C-like languages by a small
lexer; other languages are `unlexed` and use the raw line). The first rule in `RULES` order that matches wins, tried in
three tiers:

1. code characters, plus string literals passed to a call (algorithm selectors such as
   `KeyFactory.getInstance("Ed25519")`, `algorithm="RS256"`) and import paths (`import jwt from "jsonwebtoken"`).
   Arguments of log, print, format and exception calls do not count;
2. code and all string characters;
3. the raw line (comments and docstrings).

So a comment or log message on the same line can no longer claim the line from a real usage. Nothing is dropped:
tier 2 and 3 findings stay in the inventory with low confidence, because remediation companions, suppressions and
patch protection (`lost_findings`) need every finding.

## Evidence

- `syntactic_match`: the rule matched the source line
- `code`: at least one match lies in code, not in a comment, docstring or string literal
- `ast_call_resolved`: a Python AST call to the crypto API was resolved through the file's imports
- `import_resolved`: the file imports a module bound to this rule (aegis/rules.py RULE_IMPORTS)
- `call_argument`: the match is in a string literal passed to a call (an algorithm selector such as KeyFactory.getInstance("Ed25519") or algorithm="RS256"), not to a log/print/error call, or in the module path of an import statement
- `manifest_dependency`: a dependency manifest declares a package whose purpose is this primitive (aegis/noncode.py)
- `code_corroborated`: a confirmed code finding of the same rule exists in the manifest's language
- `pem_parsed`: a PEM certificate or key, parsed to name its key algorithm (header only when unparseable)
- `config_key`: a TLS configuration directive (nginx/Apache, HAProxy, Envoy, Kubernetes Ingress)

Non-code findings (`aegis/noncode.py`): manifests matched by exact file name (`Cargo.toml`, `go.mod`, `package.json`,
`pom.xml`, `build.gradle[.kts]`, `pyproject.toml`, `Pipfile`, `requirements*.txt`), listing only packages whose sole
purpose is a quantum-vulnerable primitive (general-purpose libraries such as `cryptography` or `ring` are found through
their use in code); TLS directives in `.conf`/`.cfg`/`.yaml`/`.yml` files; PEM certificates and keys in `.pem`, `.crt`,
`.cer`, `.cert`, `.pub`, `.key` files and PEM blocks embedded in source (embedded blocks must parse). A dependency alone
scores 0.5 (needs review); it is confirmed only when code corroborates it. All carry the `non_code` flag, so the planner
lists them as unplanned: they are inventoried and ranked, never patched.

Import binding: a finding is `import_resolved` when the file imports a module matching the rule's `RULE_IMPORTS`
pattern (Python imports, Go/JS/TS import and require paths, Java imports, Rust `use` and inline crate paths, C/C++
`#include`, C# `using`, Ruby `require`; commented-out imports do not count). Otherwise it is flagged
`unresolved_import`: a bare-name match such as `"RSA": "Republic of South Africa"` or `tlsRetryLimit`.

## Context flags

- `test`: file is a test file
- `comment`: every match lies in a comment or docstring: a mention, not a usage
- `string_literal`: no match in code and at least one in a string literal
- `unlexed`: the file could not be lexed for this language; code evidence unknown
- `unresolved_import`: the file imports no module bound to this rule: a bare-name match (demoted, not dropped)
- `already_hybrid`: an Ed25519/X25519 finding whose enclosing function or, failing that, file also uses ML-KEM/ML-DSA (or names a hybrid construction such as mlkem768x25519): already hybrid
- `wire_identifier`: a matched string literal is a protocol or algorithm identifier (SSH key type or KEX name, JOSE crv/alg value); rewriting it breaks interoperability
- `non_code`: dependency manifest, TLS configuration or PEM object: inventoried and ranked, never a remediation target

## Confidence

Confidence is the sum of the points of the evidence a finding carries, capped at 1.0. A `comment` finding scores 0.

| Evidence | Points |
|---|---|
| `syntactic_match` | 0.1 |
| `code` | 0.4 |
| `call_argument` | 0.4 |
| `import_resolved` | 0.3 |
| `ast_call_resolved` | 0.2 |
| `manifest_dependency` | 0.5 |
| `code_corroborated` | 0.3 |
| `pem_parsed` | 0.9 |
| `config_key` | 0.8 |

`CONFIDENCE_THRESHOLD` = 0.8. A finding is **confirmed** at or above it: code (or a call argument)
in a file that imports a bound module (0.8), or an AST-resolved call (1.0). A code match without a resolved import
scores 0.5, a plain string literal with one 0.4; both need review.

## Binding pass (tree-sitter; Python via the stdlib `ast`)

`aegis/ts_detect.py` resolves crypto API calls and types through each file's own bindings: Go imports (with
aliases), Rust `use` lists, `as` aliases and `type` aliases, TS/JS named, namespace and default imports and
`require`, Java imports (single and wildcard), Python `import`/`from ... import ... as`. Algorithm selectors are read
from literals or same-file string constants, including `X.toLowerCase()`. The catalog is written from the libraries'
public APIs (JCA `getInstance` names, `node:crypto`, WebCrypto `subtle`, Go `crypto/*`, RustCrypto, ring/openssl,
pyca/cryptography, hashlib/hmac, PyCryptodome, JWT libraries). Rules for protocol/format libraries (X509, TLS, JWT)
fire on call sites only in Rust, so a certificate library's every enum mention does not become a finding.

- A finding is emitted only on a line without one (one finding per line), with the same evidence as the Python AST
  pass (`ast_call_resolved`, `code`, `import_resolved`) and `parser: tree-sitter`.
- On a line whose existing finding has the **same** rule (for example the regex only matched a trailing comment, as
  in `RsaPrivateKey::new(..) // RSA`), that finding's evidence is upgraded instead. IDs never depend on evidence, so
  no finding ID changes: checked on the development corpus and three public repositories (0 IDs lost).
- The inventory records `tree_sitter_pass` (`ok`, `partial` with `missing_grammars`, or `unavailable` with the
  error); tree-sitter and the grammars are part of the base install. The Python half needs only the stdlib.

## Who consumes what

- **Inventory** (`scan_path()["findings"]`, `finding_count`): every finding, with `confidence`. Remediation planning
  and eligibility, suppressions and patch protection use all of them; remediation gates on the policy's declared
  evidence (see `docs/PILOT-SCOPE.md`), not on this threshold.
- **Ranked** (`aegis.findings.ranked`): confirmed and not in a test file. Exposure counts (`hndl_exposures`,
  `tnfl_exposures`, `tnfl_long_lived`), `by_algorithm`, the dependency mapper's blast radius, call-graph hotspots, the
  CBOM and the migration planner use only these.
- The inventory also reports `confirmed_count`, `needs_review_count`, `ranked_count`, `confidence_threshold` and
  `ast_pass` (`status` `ok` or `error` with the exception; the CLI warns on `error`).

## Measured on the labelled corpus (`bench/scanner-corpus`, 251 positives, 123 labelled negatives)

| Scanner | Findings | TP | FP | Precision | Recall |
|---|---|---|---|---|---|
| Inventory before P0 (`scan_path`) | 195 | 100 | 95 | 0.51 | 0.40 |
| Inventory after P0 (`scan_path`) | 195 | 100 | 95 | 0.51 | 0.40 |
| Confirmed after P0 (`aegis.scanner:scan_confirmed`) | 115 | 99 | 16 | **0.86** | 0.39 |
| Inventory + manifests/config/PEM (`scan_path`) | 222 | 127 | 95 | 0.57 | 0.51 |
| Confirmed + manifests/config/PEM (`scan_confirmed`) | 138 | 122 | 16 | **0.88** | 0.49 |
| Inventory + binding pass (`scan_path`) | 304 | 209 | 95 | 0.69 | 0.83 |
| Confirmed + binding pass (`scan_confirmed`) | 224 | 208 | 16 | **0.93** | 0.83 |

On the independent held-out corpus (`bench/scanner-heldout`, 337 positives) the confirmed view moves from precision
0.89 / recall 0.38 (before) to 0.91 / 0.48 (manifests/config/PEM) to **0.94 / 0.82** (binding pass); see
`docs/MEASUREMENTS.md`. The development-corpus rows above, which the non-code catalogs were written alongside; treat them as
tuned. Independent numbers come from the held-out corpus (see `docs/MEASUREMENTS.md`).

Reproduce: `python -m aegis bench-scanner --scanner aegis.scanner:scan_confirmed`. The recall gate
(`--gate`, label-level against `bench/scanner-baseline.json`) passes unchanged for the inventory.

Known gaps: one-hop local wrappers (`keys.NewEd25519()` calling `crypto/ed25519` in another file) are not resolved, so
such a call is `unresolved_import` (the one positive the confirmed view loses). Recall is bounded by the rule regexes
(for example `RsaPrivateKey::new` is not an RSA pattern, so a trailing `// RSA` comment is all that matches) and by
one finding per line. Manifest dependencies that no code corroborates stay below the confirmed threshold (the
confirmed view loses them by design).

## Call context (blast radius)

Every confirmed finding inside a function also carries `call_context` (`aegis/context.py`): the containing function
(the stable-ID symbol), `same_file_callers`, `same_module_callers` (`path::symbol`, same directory) and `fan_in`. An
edge is a code line (not a comment or string) that calls the function by name, attributed to that line's enclosing
symbol; constructors are called through their class name. It is lexical and per module: cheap and language-agnostic,
but it misses dynamic dispatch and cross-module calls and can over-connect common names, so it is a ranking signal,
not a correctness claim. The dependency mapper adds `call_fan_in` (distinct callers of a module's crypto-bearing
functions) to each module and `2 x call_fan_in` to its `blast_radius_score`.
