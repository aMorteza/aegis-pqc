#!/usr/bin/env bash
# Un-amortized stress matrix on a Linux netns host (bash 3.2 compatible):
#   scripts/run_unamortized.sh <user@host>
# Short cold-start bursts (setup + Mode C handshake count against the first messages) and frequent Mode C rekeys
# (a fresh hybrid handshake every K messages), per link profile. Thresholds in profiles/links.json are unchanged.
# Results: out/ashland-unamortized/<profile>-<variant>/ and out/ashland-unamortized/commands.log
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
TARGET="${1:?usage: run_unamortized.sh <user@host>}"
BASE="ashland-unamortized"
mkdir -p "$HERE/out/$BASE"
LOG="$HERE/out/$BASE/commands.log"
: > "$LOG"
run() {  # run <profile> <variant> [suite args...]
  local profile="$1" variant="$2"; shift 2
  local sub="$BASE/$profile-$variant"
  echo "PQC_OUT_SUBDIR=$sub scripts/run_remote_hetzner.sh <target> $profile $*" >> "$LOG"
  set +e
  PQC_OUT_SUBDIR="$sub" "$HERE/scripts/run_remote_hetzner.sh" "$TARGET" "$profile" "$@"
  echo "rc=$? $sub" >> "$LOG"
  set -e
}
run ot_substation burst50   --n 50  --cold-start
run ot_substation rekey25   --n 200 --rekey-every 25
run satcom_geo    burst20   --n 20  --cold-start
run satcom_geo    rekey50   --n 200 --rekey-every 50
run iot_lpwan     burst20   --n 20  --cold-start
run iot_lpwan     rekey25   --n 100 --rekey-every 25
