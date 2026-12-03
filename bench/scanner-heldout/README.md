# Scanner held-out corpus

A **held-out** test set for crypto-inventory scanners. It uses the same layout, label
schema and closed-world scoring as `bench/scanner-corpus` (see that README and
`labels.schema.json`), but it was written independently.

## Independence

- The author did not open the development corpus (`bench/scanner-corpus/files/`,
  `labels.jsonl`), the scanner source (`aegis/rules.py`, `scanner.py`, `findings.py`,
  `ast_scan.py`), `docs/MEASUREMENTS.md` or `bench/scanner-baseline.json`.
- The only files read were the dev corpus README (for rule definitions), its label schema,
  and `aegis/scanner_bench.py` (to learn how labels are validated).
- No scanner was run on this corpus while it was being written. Only label syntax was
  checked: `python -c "from aegis.scanner_bench import load_labels; print(len(load_labels('bench/scanner-heldout')))"`.
- The hard negatives are new traps (FX "ECB" rates, `ecbuild`, `rsaFeed`, "dsa" as a finance
  or scheduling acronym, `md5sum` help text, `tls*` timeout and tier identifiers, mocks). They
  are not copies of the dev corpus's known traps.

## How it was produced

Five small, made-up services, each written from the public docs of the libraries it uses
(not compiled, and not copied from any repository):

| bucket | service | libraries and idioms |
|---|---|---|
| python | `ledgerd` | cryptography (rsa/ec/ed25519/dsa/dh/x25519, PSS/OAEP/PKCS1v15, ECB, AESGCM), PyNaCl, PyJWT, python-jose, hashlib/hmac, ssl, pyOpenSSL, paramiko, pycryptodomex, liboqs |
| go | `edgegate` | crypto/{tls,x509,rsa,ecdsa,ed25519,ecdh,dsa,md5,sha1,mlkem}, x/crypto/{curve25519,ssh}, golang-jwt v5, lestrrat jwx |
| rust | `vaultsync` | rsa, p256, ed25519-dalek, x25519-dalek, ring, openssl, aes+ecb, sha1, md-5, rustls/tokio-rustls, rustls-pemfile, x509-parser, jsonwebtoken, ml-kem, mockall |
| typescript | `storefront-api` | node:crypto, WebCrypto `subtle`, jsonwebtoken, jose, node-forge, md5, node:https/tls |
| java | `billing` | JCA `getInstance(...)`, BouncyCastle PKIX, jjwt, Nimbus, JSSE, Mockito |
| config | — | nginx, Kubernetes Ingress + cert-manager, Envoy, HAProxy, two self-signed certs (RSA, P-256), two public keys (RSA, Ed25519) |

The code includes the kinds of indirection real code has: import aliases, algorithm names
held in constants, one-hop wrappers, re-exports with renames, and hand-rolled per-block ECB
loops in Go and Rust. PEM material was generated locally with `openssl`, and the private keys
were deleted. Labels were produced by a small script that turns (path, anchor, rule, evidence)
into line numbers and fails unless the anchor matches exactly one line.

## Counts

698 labels: 337 positive, 173 hard negative, 188 ignore (`expected: null`); 63 are in test
code (`context: ["test"]`). That is more positives than the 200-260 first planned. Nothing
was trimmed.

Positives / hard negatives per rule and bucket. A negative's `rule_id` names the rule its
text tempts. Scoring ignores it, because any finding on a negative line is a false positive.

| rule | python | go | rust | typescript | java | config |
|---|---|---|---|---|---|---|
| RSA_KEYGEN | 17/8 | 7/4 | 6/5 | 5/7 | 5/1 | 1/2 |
| ECDSA | 8/5 | 6/5 | 3/0 | 2/0 | 5/0 | 1/0 |
| ED25519 | 7/2 | 10/3 | 9/2 | 3/1 | 3/0 | 1/0 |
| ECDH_X25519 | 8/5 | 9/8 | 9/5 | 4/0 | 1/0 | 1/1 |
| DSA_DH | 5/3 | 4/2 | 4/0 | 1/0 | 2/1 | 2/0 |
| SHA1_MD5 | 6/12 | 7/10 | 7/11 | 6/6 | 3/2 | 0/2 |
| AES_WEAK_ECB | 2/10 | 2/5 | 5/2 | 1/6 | 2/8 | 0/7 |
| JWT_CLASSICAL | 10/2 | 11/1 | 7/0 | 10/0 | 16/4 | 0/0 |
| TLS_CLASSICAL | 7/2 | 8/5 | 8/0 | 4/0 | 9/3 | 17/0 |
| X509 | 10/1 | 6/1 | 6/1 | 3/0 | 10/1 | 5/0 |

One negative (a "no cryptography here" comment) uses `*`.
Positive evidence: 164 call, 84 import, 27 config key, 23 manifest, 18 type use, 17 wrapper
call, 4 PEM. Negative evidence: 50 safe variant, 30 comment, 26 identifier, 19 mock, 15 string,
15 unrelated word, 14 log message, 4 docstring.

## Labelling conventions (judgement calls)

- **Ignore (`null`)** is used for: algorithm-agnostic loaders (`load_pem_public_key`,
  `ParseAuthorizedKey`); multi-purpose manifest dependencies (`cryptography`, `ring`,
  `openssl`, `pynacl`, BouncyCastle); bare algorithm-name string constants (`"RS256"`,
  `"md5"`, `"aes-128-ecb"`, `"DSA"`), where the *use site* is the positive; method calls whose
  line names no algorithm or classical API and get it only from a local's type
  (`key.sign(msg)`, `vk.verify(...)`, `signer.sign_with_rng(...)`, `builder.sign(...)`,
  `kpg.generateKeyPair()`); type annotations in
  function signatures; HS256 JWT calls; cert/key file paths.
- Library symbols that name an algorithm (`jwtlib.SigningMethodES384`, `Algorithm::ES256`,
  `crypto.SHA1`, `ec.SECP256R1`) are positives (`type_use`).
- NIST-curve ECDH uses `ECDH_X25519` with `accept_rules: ["ECDSA"]`. RSA or EC certificates
  use `X509`, accepting the key rule. TLS curve lists that still offer classical groups
  after a hybrid (`X25519MLKEM768:X25519:P-256`) are positives. A hybrid-only list is a
  `safe_variant` negative.
- Non-security uses of MD5 or SHA-1 (`usedforsecurity=False`, cache keys, Gravatar) are
  positives, because they are still inventory items.
- Multi-line struct or builder calls carry one label with an `end_line` span. Hand-rolled ECB
  loops are labelled on the loop header, with the span running through the per-block call.

## Rule for developers

Read only the aggregate numbers from this corpus (`tools/measure.py`, `bench-scanner --corpus bench/scanner-heldout`).
Never inspect its individual misses or false positives while tuning a detector: once you do, it is no longer held out.
Tune against `bench/scanner-corpus`; if this corpus is ever used for tuning, replace it with a new independent one.
