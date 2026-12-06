#!/usr/bin/env bash
# Live smoke check for `aegis remediate --agent-loop`. Operator-run: no CI job, no keys committed.
#   PROVIDER=ollama MODEL=qwen2.5-coder scripts/agent-loop-smoke.sh
# Preset providers read their key from the environment (OPENAI_API_KEY, GEMINI_API_KEY, ...). Exits non-zero
# unless the verdict is SHIP and the signed bundle verifies.
# Model-written code runs in the network-isolated Docker sandbox: build the image first with `aegis sandbox build`
# (IMAGE defaults to its local tag). UNSANDBOXED=1 runs it on this host, with network, instead: only for a model
# and machine you trust.
set -euo pipefail

PROVIDER="${PROVIDER:-ollama}"
MODEL="${MODEL:?set MODEL to the model name (for example MODEL=qwen2.5-coder)}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
PY="${PYTHON:-python3}"
OUT="${OUT:-$(mktemp -d)/run}"
IMAGE="${IMAGE:-aegis-sandbox-python:local}"
cd "$ROOT"

# Never touch the operator's real key store unless they point AEGIS_HOME at one on purpose. A key store this script
# creates is removed on exit; OUT (run record, tree, bundles) is kept.
CREATED_HOME=""
cleanup() {
  if [ -n "$CREATED_HOME" ]; then rm -rf -- "$CREATED_HOME"; fi
  echo "smoke: output kept in $OUT"
}
trap cleanup EXIT
if [ -z "${AEGIS_HOME:-}" ]; then
  CREATED_HOME="$(mktemp -d)"; AEGIS_HOME="$CREATED_HOME"; export AEGIS_HOME
  "$PY" -m aegis keygen bundle >/dev/null
fi
FP="$("$PY" -m aegis keygen --show | awk '/^bundle .*fingerprint:/ {print $NF; exit}')"
[ -n "$FP" ] || { echo "smoke: no bundle fingerprint under $AEGIS_HOME" >&2; exit 1; }

if [ "${UNSANDBOXED:-}" = "1" ]; then
  echo "smoke: WARNING - UNSANDBOXED=1: model-written code and tests run on this host, with network access" >&2
  SANDBOX=(--sandbox none --allow-unsandboxed)
else
  SANDBOX=(--sandbox docker --image "$IMAGE")
fi

echo "smoke: provider=$PROVIDER model=$MODEL sandbox=${SANDBOX[*]}"
echo "smoke: AEGIS_HOME=$AEGIS_HOME trusting bundle fingerprint $FP"

"$PY" -m aegis remediate tests/fixtures/remediation/wrapper/before --out "$OUT" --agent-loop \
  --provider "$PROVIDER" --model "$MODEL" "${SANDBOX[@]}" --rollout cutover \
  || { echo "smoke: FAIL - remediate did not SHIP (see $OUT/remediation-run.json)" >&2; exit 1; }

shopt -s nullglob
bundles=("$OUT"/tree/.aegis/attestations/*.json)
[ "${#bundles[@]}" -gt 0 ] || { echo "smoke: FAIL - no bundle written" >&2; exit 1; }
for b in "${bundles[@]}"; do
  "$PY" tools/aegis-verify.py bundle "$b" --trust "$FP" \
    || { echo "smoke: FAIL - bundle $b did not verify" >&2; exit 1; }
done

"$PY" - "$OUT/remediation-run.json" "$PROVIDER" "$MODEL" <<'PYEOF'
import json, sys
rec = json.load(open(sys.argv[1]))
bad = [i for i in rec["items"] if i["verdict"] != "SHIP"]
if not rec["items"] or bad:
    sys.exit("smoke: FAIL - verdict is not SHIP for every item")
for it in rec["items"]:
    a = it.get("agent") or {}
    print(f"smoke: {it['id']} SHIP turns={a.get('turns')} tool_calls={a.get('tool_calls')} retries={a.get('retries')} "
          f"input_tokens={a.get('input_tokens')} output_tokens={a.get('output_tokens')}")
print(f"smoke: PASS provider={sys.argv[2]} model={sys.argv[3]}")
PYEOF
