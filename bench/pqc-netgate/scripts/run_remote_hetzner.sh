#!/usr/bin/env bash
# One-command orchestrator, run from macOS (bash 3.2 compatible).
#
#   scripts/run_remote_hetzner.sh <user@host> [profile] [extra suite args...]
#   scripts/run_remote_hetzner.sh [--local [profile]]        # no target: macOS loopback dry-run
#
# Env: PQC_SSH_OPTS    extra ssh options, e.g. "-p 2222 -i ~/.ssh/hetzner"
#      PQC_OUT_SUBDIR  save results under ./out/<subdir>/ (e.g. ashland-n500/ot_substation-default)
# Runtime controls pass through to the suite: --gc-disable  --pin-cpu <core>
#
# Remote flow: rsync repo -> ~/pqc-netgate, bootstrap .venv, run netns suite for all
# three modes, pull out/ back to ./out/, ensure namespaces are torn down.
set -euo pipefail

HERE="$(cd "$(dirname "$0")/.." && pwd)"
TARGET="${1:---local}"
[ $# -gt 0 ] && shift
PROFILE="${1:-satcom_geo}"; [ $# -gt 0 ] && shift
REMOTE_DIR="pqc-netgate"   # relative to remote $HOME; no spaces
OUT="$HERE/out${PQC_OUT_SUBDIR:+/$PQC_OUT_SUBDIR}"

if [ "$TARGET" = "--local" ]; then
  cd "$HERE"
  [ -x .venv/bin/python ] || python3 -m venv .venv
  .venv/bin/pip install -q -r requirements.txt
  PYTHONPATH=src .venv/bin/python -m pytest -q tests
  set +e
  PYTHONPATH=src .venv/bin/python -m pqc_netgate.suite --dry-run --profile "$PROFILE" --out "$OUT" "$@"
  rc=$?
  rm -rf "$OUT/keys"
  exit $rc
fi

CTL="$HOME/.ssh/pqc-netgate-%r@%h:%p"
SSH_OPTS="-o ControlMaster=auto -o ControlPath=$CTL -o ControlPersist=120 -o ServerAliveInterval=30 ${PQC_SSH_OPTS:-}"
# sudo only when the remote user is not root (Hetzner default login is root; minimal Debian may lack sudo)
RSUDO='$( [ "$(id -u)" -eq 0 ] || echo sudo )'

cleanup() {
  # Belt and braces: harness already traps, but never leave namespaces behind.
  ssh $SSH_OPTS "$TARGET" "cd $REMOTE_DIR 2>/dev/null && $RSUDO bash scripts/netns_harness.sh down" </dev/null >/dev/null 2>&1 || true
  ssh $SSH_OPTS -O exit "$TARGET" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "[local] ensuring rsync on $TARGET"
ssh $SSH_OPTS "$TARGET" "command -v rsync >/dev/null || { $RSUDO apt-get update -qq && $RSUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq rsync; }"

echo "[local] syncing repo -> $TARGET:~/$REMOTE_DIR"
rsync -az --delete \
  --exclude '.venv/' --exclude 'out/' --exclude '__pycache__/' --exclude '.pytest_cache/' --exclude '*.egg-info/' \
  -e "ssh $SSH_OPTS" "$HERE/" "$TARGET:$REMOTE_DIR/"

echo "[local] running suite on $TARGET (profile=$PROFILE)"
set +e
ssh -t $SSH_OPTS "$TARGET" "cd $REMOTE_DIR && bash scripts/remote_exec.sh $PROFILE $*"
rc=$?
set -e

echo "[local] pulling results -> $OUT/"
mkdir -p "$OUT"
rsync -az --exclude 'keys/' -e "ssh $SSH_OPTS" "$TARGET:$REMOTE_DIR/out/" "$OUT/" || echo "[local] WARN: nothing to pull"

if [ -f "$OUT/determinism-summary.md" ]; then
  cat "$OUT/determinism-summary.md"
  echo "[local] verdict: $OUT/determinism-verdict.json"
fi
exit $rc
