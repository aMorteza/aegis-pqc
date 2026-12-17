#!/usr/bin/env bash
# Un-amortized stress matrix on a Linux netns host (bash 3.2 compatible):
#   scripts/run_unamortized_async.sh <user@host>
# (a fresh hybrid handshake every K messages), per link profile. Thresholds in profiles/links.json are unchanged.
# Results: out/ashland-unamortized-async/<profile>-<variant>/ and out/ashland-unamortized/commands.log
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
TARGET="${1:?usage: run_unamortized.sh <user@host>}"
BASE="ashland-unamortized-async"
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
run ot_substation rekey25   --n 200 --rekey-every 25 --rekey-async
run satcom_geo    rekey50   --n 200 --rekey-every 50 --rekey-async
run iot_lpwan     rekey25   --n 100 --rekey-every 25 --rekey-async
