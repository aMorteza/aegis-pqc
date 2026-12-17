#!/usr/bin/env bash
# Ashland n=500 validation + runtime-determinism pass (run from macOS; bash 3.2 compatible).
#
#   scripts/run_ashland_n500.sh <ASHLAND_USER@ASHLAND_HOST> [pin_core]
#
# Runs, each with n=500 and the unchanged profiles/links.json thresholds:
#   satcom_geo, iot_lpwan, ot_substation           default Python runtime
#   ot_substation                                  --gc-disable --pin-cpu <pin_core> (default 0)
# Results: out/ashland-n500/<profile>-<variant>/ ; exact commands + exit codes: out/ashland-n500/commands.log
# Comparison + diagnostics: out/ashland-n500/COMPARISON.md
set -uo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
TARGET="${1:?usage: $0 <ASHLAND_USER@ASHLAND_HOST> [pin_core]}"
CORE="${2:-0}"
BASE="ashland-n500"
OUTDIR="$HERE/out/$BASE"
mkdir -p "$OUTDIR"
LOG="$OUTDIR/commands.log"
: > "$LOG"

run() {  # run <variant> <profile> [suite args...]
  local variant="$1" profile="$2"; shift 2
  local sub="$BASE/$profile-$variant"
  local cmd="PQC_OUT_SUBDIR=$sub scripts/run_remote_hetzner.sh $TARGET $profile --n 500 $*"
  echo "[ashland] $cmd"
  local t0; t0=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  PQC_OUT_SUBDIR="$sub" "$HERE/scripts/run_remote_hetzner.sh" "$TARGET" "$profile" --n 500 "$@"
  local rc=$?
  printf '%s\trc=%s\t%s\n' "$t0" "$rc" "$cmd" >> "$LOG"
  # rc 0 = candidate SHIP, 3 = candidate HOLD; anything else is a harness failure
  if [ "$rc" -ne 0 ] && [ "$rc" -ne 3 ]; then echo "[ashland] WARN: $profile/$variant harness rc=$rc"; fi
}

run default satcom_geo
run default iot_lpwan
run default ot_substation
run gc-pinned ot_substation --gc-disable --pin-cpu "$CORE"

PYTHONPATH="$HERE/src" "$HERE/.venv/bin/python" -m pqc_netgate.compare "$OUTDIR" > "$OUTDIR/COMPARISON.md"
cat "$OUTDIR/COMPARISON.md"
echo "[ashland] commands: $LOG"
