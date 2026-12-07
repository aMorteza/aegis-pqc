#!/bin/sh
# Independent verification of the run's bundle with the standalone verifier (needs only pqcrypto).
# Usage: verify.sh <run-dir> <attestation.json>
set -eu
RUN="$1"; A="$2"
# Pin the scope from the Aegis release's own default scope document, not from the bundle being checked.
SCOPE=$("$RUN/venv/bin/python" -c "from aegis.scope import load; print(load().sha3)")
exec "$RUN/venv/bin/python" -I "$RUN/aegis-src/tools/aegis-verify.py" bundle "$A" \
  --trust "$(cat "$RUN/signer-fingerprint.txt")" --require-scope "$SCOPE" \
  --min-mutation-score 1.0 --max-equivalent 0 --min-mutants 10 \
  --base-commit 1a5f69cd --require-rollout staged
