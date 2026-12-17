#!/usr/bin/env bash
# Runs ON the Linux physics runner (invoked by run_remote_hetzner.sh over ssh -t).
#   bash scripts/remote_exec.sh <profile> [extra suite args...]
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
PROFILE="${1:-satcom_geo}"; shift || true

SUDO=""; [ "$(id -u)" -eq 0 ] || SUDO="sudo"

# 1. system deps (install only what is missing; never touches network config)
need=""
command -v ip       >/dev/null 2>&1 || need="$need iproute2"
command -v ethtool  >/dev/null 2>&1 || need="$need ethtool"
command -v tcpdump  >/dev/null 2>&1 || need="$need tcpdump"
command -v rsync    >/dev/null 2>&1 || need="$need rsync"
python3 -c 'import ensurepip, venv' >/dev/null 2>&1 || need="$need python3-venv"
if [ -n "$need" ]; then
  echo "[remote] installing:$need"
  $SUDO apt-get update -qq
  $SUDO env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq $need
fi
python3 -c 'import sys; assert sys.version_info >= (3, 11), sys.version' \
  || { echo "[remote] python3 >= 3.11 required"; exit 1; }

# 2. isolated venv (created once; deps refreshed if requirements changed)
if [ ! -x .venv/bin/python ]; then
  echo "[remote] creating .venv"
  python3 -m venv .venv
fi
if ! cmp -s requirements.txt .venv/.req-stamp 2>/dev/null; then
  .venv/bin/pip install -q --upgrade pip
  .venv/bin/pip install -q -r requirements.txt
  cp requirements.txt .venv/.req-stamp
fi

# 3. local unit tests on the runner too (fast, no root)
PYTHONPATH=src .venv/bin/python -m pytest -q tests

# 4. namespace suite (harness guarantees teardown via trap)
rm -rf out && mkdir -p out
set +e
$SUDO env PYTHONPATH="$PWD/src" scripts/netns_harness.sh run "$PROFILE" -- \
  "$PWD/.venv/bin/python" -m pqc_netgate.suite --netns --profile "$PROFILE" --out "$PWD/out" "$@"
rc=$?
set -e
$SUDO scripts/netns_harness.sh down || true
$SUDO rm -rf out/keys          # private keys never leave the runner
[ -n "$SUDO" ] && $SUDO chown -R "$(id -u):$(id -g)" out || true
echo "[remote] suite rc=$rc (0=candidate SHIP, 3=candidate HOLD)"
exit "$rc"
