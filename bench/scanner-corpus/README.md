# Scanner accuracy corpus

Labelled code, manifests, configs and certificates used to measure the precision and
recall of `aegis scan` (or any scanner). This is step 1 of the low-false-positive scanner
plan: the numbers that later scanner changes are judged by.

```bash
python -m aegis bench-scanner                       # table: per rule / language / evidence type
python -m aegis bench-scanner --out report.json     # full JSON report
python -m aegis bench-scanner --gate                # CI gate (exit 1 on failure)
python -m aegis bench-scanner --scanner pkg.mod:fn  # any scanner: fn(root) -> inventory dict or list
python -m aegis bench-scanner --write-baseline      # refresh bench/scanner-baseline.json
python -m aegis bench-scanner --fix-lines           # re-anchor labels after editing a corpus file
```

All code here is original, written for this corpus; it is not meant to compile. Certificates
and the public key were generated locally for this corpus. No private key is committed (a test
enforces it).

## Layout

- `files/<language>/...`: what the scanner sees. The first directory is the language
  bucket: `python`, `go`, `rust`, `typescript`, `java`, `c`, `cpp`, `csharp`, plus `config` for language-neutral
  files (nginx, Kubernetes, PEM). Manifests sit in their ecosystem (`requirements.txt`,
  `go.mod`, `Cargo.toml`, `package.json`, `pom.xml`).
- `labels.jsonl`: one label per line; schema in `labels.schema.json`.

## Labels

| field | meaning |
|---|---|
| `id` | stable id `<path>#<rule>.<evidence>.<n>`; baselines reference it |
| `path`, `line`, `end_line` | location (1-based, inclusive span) |
| `rule_id` | one of the ten rule ids in `aegis/rules.py`, or `*` (any rule) for negatives |
| `expected` | `true` a finding is required; `false` any finding is a false positive; `null` don't care |
| `evidence` | positive: `import call type_use wrapper_call manifest_dependency pem_parsed config_key`; negative: `comment docstring string_literal log_message identifier unrelated_word mock safe_variant`; null: `ambiguous` |
| `accept_rules` | other rules that also count as a hit (e.g. an RSA certificate reported as `RSA_KEYGEN` instead of `X509`); recall still goes to `rule_id` |
| `context` | `["test"]` for test code (amendment 2: classify tests, do not drop them) |
| `anchor` | text that must be on `line`; the loader fails on drift |

**Scoring is closed-world.** Every finding that hits no positive label is a false positive,
attributed to the negative label on that line (its `evidence` is the FP pattern), else
`wrong_rule` (a positive for a different rule is there), else `unlabelled`. A second finding
inside an already-matched positive span is a `duplicate`: reported, but neither TP nor FP,
so a line-level scanner is not punished for firing on two lines of one multi-line call.
Findings on `expected: null` lines are excluded. A finding whose span is longer than
`MAX_MATCH_SPAN` (6) lines matches on its start line only, so a whole-function span cannot
claim whatever positive lies inside it. Findings without a rule, path or valid line are
counted as `dropped`, and the gate fails if there are any. Metrics with an empty
denominator are `null`, never 0 or 1.

## What counts as a positive

A positive is a place a migration engineer must look at: an import of a classical-crypto
module, a call or type use that creates or uses a quantum-vulnerable primitive, a manifest
dependency on a library whose only purpose is that primitive, a TLS configuration key, or a
PEM object. Per rule:

- `RSA_KEYGEN`: any RSA key generation, load, sign, verify or encrypt (including `SHA256withRSA`, PSS padding).
- `ECDSA`: ECDSA or EC keys on NIST/secp curves (P-256, P-384, secp256r1/k1).
- `ED25519`: Ed25519 keys and signatures.
- `ECDH_X25519`: X25519 and ECDH key agreement (NIST-curve ECDH also accepts `ECDSA`).
- `DSA_DH`: DSA and finite-field Diffie-Hellman.
- `SHA1_MD5`: SHA-1 or MD5 digests or HMACs.
- `AES_WEAK_ECB`: AES in ECB mode, including Java's `Cipher.getInstance("AES")` (provider default ECB) and hand-rolled per-block loops.
- `JWT_CLASSICAL`: JWT libraries and RS*/ES* signing or verification.
- `TLS_CLASSICAL`: TLS stack configuration and use (contexts, configs, listeners, server config keys).
- `X509`: certificate parsing, building, pools and PEM certificates.

Safe variants (SHA-256, AES-GCM, hybrid `X25519MLKEM768`) are labelled as negatives.

## Coverage (positives / hard negatives per rule and language)

| rule | python | go | rust | typescript | java | c | cpp | csharp | config |
|---|---|---|---|---|---|---|---|---|---|
| RSA_KEYGEN | 11/7 | 13/4 | 8/3 | 6/3 | 6/6 | 13/6 | 4/4 | 8/7 | 1/0 |
| ECDSA | 4/2 | 5/2 | 3/2 | 3/0 | 5/0 | 6/1 | 6/1 | 2/0 | - |
| ED25519 | 5/2 | 8/2 | 7/2 | 2/1 | 3/1 | 4/0 | 1/0 | - | - |
| ECDH_X25519 | 5/3 | 4/2 | 5/3 | 3/2 | 2/3 | 4/1 | - | 3/0 | 1/1 |
| DSA_DH | 3/2 | 3/1 | 3/1 | 2/0 | 2/2 | 4/1 | - | 1/0 | - |
| SHA1_MD5 | 5/4 | 6/3 | 6/3 | 5/2 | 3/2 | 5/4 | 4/1 | 5/2 | - |
| AES_WEAK_ECB | 3/3 | 1/2 | 4/3 | 2/1 | 2/1 | 2/1 | - | 2/2 | - |
| JWT_CLASSICAL | 7/3 | 4/1 | 6/1 | 10/4 | 6/1 | - | - | 5/2 | - |
| TLS_CLASSICAL | 6/8 | 7/5 | 7/4 | 4/2 | 6/3 | 12/5 | - | 2/0 | 6/1 |
| X509 | 6/3 | 5/1 | 2/1 | 2/1 | 5/1 | 9/0 | - | 2/1 | 2/0 |

Hard negatives labelled `*` (any rule) are not in the table: 4 in `c`, 1 each in `python`,
`typescript` and `csharp`.

599 labels: 355 positive, 167 hard negative, 77 ignore; 23 labels are in test code.
Positive evidence mix: 205 call, 66 import, 38 type use, 17 manifest, 15 one-hop wrapper
call, 10 config key, 4 PEM. Negative mix: 37 comment, 32 unrelated word, 26 safe variant,
26 identifier, 20 string, 16 log message, 6 docstring, 4 mock.

The `c`, `cpp` and `csharp` buckets (an update agent on OpenSSL and libsodium, a C++ release
signer on OpenSSL, a .NET ledger service) were written from the libraries' public APIs. They
cover OpenSSL 3 name/fetch APIs with constant selectors, `NID_*` and `EVP_PKEY_*` selectors,
libsodium sign/box/scalarmult (and its size helpers and symmetric `crypto_secretbox` as
negatives), includes resolved through a repository header (`vault.c` and `verify.cc` include
OpenSSL only via `agent.h` / `signer.h`), the C++ "most vexing parse", .NET `using` aliases,
locals created from crypto types, HMAC-signed JWTs as a safe variant, and a non-crypto class
named `RSA` without a crypto `using`. Lines that carry two rules (`RSA_sign(NID_sha1, ..)`,
`case NID_sha1WithRSAEncryption:`, `SignData(.., HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1)`)
have one label per rule.

## Bias critique and known gaps

Read the numbers with these limits in mind.

1. **Written by people who know the baseline regex.** The positives were written from each
   language's crypto APIs, not checked against the regex first. The hard negatives, though,
   deliberately include the known regex traps: "RSA" as a country code, `generate…rsa`
   inside "universal", `modprobe`, `RES256`, `rtls`/`tlsh`. That makes today's precision
   a pessimistic number, and the same trap repeats across five languages. It is a
   regression corpus, not an estimate of precision on real code. The framework's held-out
   audit of clean OSS repositories is still to do.
2. **Thin cells.** Go ECB (1 positive; Go has no ECB mode, so this is a hand-rolled loop),
   ECDSA and DSA_DH hard negatives in TypeScript and Java, JWT negatives outside TypeScript,
   and every `config` cell. A rule×language precision computed from fewer than ~5 findings
   is noise. The report gives `n` next to every ratio.
3. **Negatives cluster in obviously non-crypto files** (`report.*`). A stage-1 "no crypto
   import, drop the file" filter removes them for free. Some co-located negatives exist
   (comments, logs, error strings and mocks inside crypto files), but there should be
   more before stage-1 gains are credited.
4. **Evidence the regex scanner cannot see by design:** manifests, PEM and config files
   are never opened (extension allow-list), and one-hop wrappers need resolution
   (amendment 4). These show as 0% recall rows in `per_evidence`. They are targets, not
   bugs in the corpus.
5. **Missing patterns:** DER/PKCS#12/JKS keystores, PEM inside Go and Java sources,
   lock files (`Cargo.lock`, `go.sum`, `package-lock.json`), Gradle, `pyproject.toml`,
   JavaScript (`.js`, which the scanner does scan), Ruby, C++ libraries other than OpenSSL
   (Botan, Crypto++), BouncyCastle for .NET, generated and vendored
   code (stage 0), reflection and dynamic `getattr` dispatch, Kotlin/Scala, and the
   Rust `ring`/`openssl` crates.
6. **One author, one review.** Labels such as "a type annotation is a positive" or
   "`ours.exchange(peer)` is X25519 use" are judgement calls. Lines where a reasonable
   scanner could go either way are `expected: null` (77 of them) instead of being forced.
7. **The C, C++ and C# buckets were written alongside their catalog** (same author, same
   change), so their binding-pass recall is tuned, not measured. Their positives follow
   the rule definitions above, including where the scanner misses by design (X509 and TLS
   are call-site-only rules in C, C++ and C#, so `#include <openssl/x509.h>`, `X509 *`
   return types and `using System.IdentityModel.Tokens.Jwt;` are labelled positives and
   missed). The held-out corpus has no C, C++ or C# code yet.

## Adding to the corpus

Add the file under `files/<language>/`, append labels to `labels.jsonl` (give each an
`anchor`), run `python -m aegis bench-scanner --fix-lines` if you edited an existing file,
then `--write-baseline`. The pytest gate fails until the baseline is refreshed, because
the baseline records the corpus digest.
