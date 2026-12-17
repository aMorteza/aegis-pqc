#!/usr/bin/env bash
# pqc-netgate network-namespace harness (Linux, root).
#
#   sudo scripts/netns_harness.sh up     <profile>     # create + shape
#   sudo scripts/netns_harness.sh down                 # teardown (idempotent)
#   sudo scripts/netns_harness.sh status
#   sudo scripts/netns_harness.sh run    <profile> -- <cmd...>
#        up -> run cmd -> ALWAYS down (trap EXIT INT TERM)
#
# Guardrails: every ip/ethtool/tc mutation is scoped to ns_pqc_client /
# ns_pqc_server. The veth pair is created directly inside the namespaces, so the
# root namespace (eth0, default route, SSH) is never touched.
set -euo pipefail

NS_C=ns_pqc_client
NS_S=ns_pqc_server
IF_C=veth_c
IF_S=veth_s
IP_C=10.200.1.1/24
IP_S=10.200.1.2/24
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROFILES="${PQC_PROFILES:-$HERE/../profiles/links.json}"

log() { printf '[netns] %s\n' "$*" >&2; }
die() { log "ERROR: $*"; exit 1; }

require_root() { [ "$(id -u)" -eq 0 ] || die "must run as root (sudo)"; }
require_tools() {
  local t missing=""
  for t in ip tc ethtool tcpdump python3; do command -v "$t" >/dev/null 2>&1 || missing="$missing $t"; done
  [ -z "$missing" ] || die "missing tools:$missing (apt-get install -y iproute2 ethtool tcpdump python3)"
}

nsx() { local ns="$1"; shift; ip netns exec "$ns" "$@"; }

down() {
  local ns
  for ns in "$NS_C" "$NS_S"; do
    if ip netns list 2>/dev/null | awk '{print $1}' | grep -qx "$ns"; then
      ip netns del "$ns" && log "deleted $ns"   # deleting the ns destroys its veth end + qdiscs
    fi
  done
}

profile_val() {  # profile_val <profile> <key>
  python3 - "$PROFILES" "$1" "$2" <<'PY'
import json, sys
p = json.load(open(sys.argv[1]))["profiles"]
if sys.argv[2] not in p:
    sys.exit(f"unknown profile {sys.argv[2]}; have: {', '.join(p)}")
print(p[sys.argv[2]]["link"][sys.argv[3]])
PY
}

disable_offloads() {  # one feature at a time; absent features (e.g. ufo) are ignored
  local ns="$1" ifc="$2" f
  for f in gso tso gro ufo lro tx-udp-segmentation; do
    nsx "$ns" ethtool -K "$ifc" "$f" off >/dev/null 2>&1 || true
  done
  nsx "$ns" ethtool -k "$ifc" 2>/dev/null \
    | grep -E '^(generic-segmentation-offload|tcp-segmentation-offload|generic-receive-offload|udp-fragmentation-offload):' \
    | sed "s/^/[netns]   $ifc /" >&2 || true
}

up() {
  local prof="$1"
  local mtu delay jitter loss rate limit
  mtu=$(profile_val "$prof" mtu)
  delay=$(profile_val "$prof" delay_ms)
  jitter=$(profile_val "$prof" jitter_ms)
  loss=$(profile_val "$prof" loss_pct)
  rate=$(profile_val "$prof" rate_kbit)
  limit=$(profile_val "$prof" netem_limit)

  down  # idempotent: remove any stale namespaces first
  ip netns add "$NS_C"
  ip netns add "$NS_S"
  # Created directly inside the namespaces: no interface ever appears in the root ns.
  ip link add "$IF_C" netns "$NS_C" type veth peer name "$IF_S" netns "$NS_S"

  local ns ifc addr
  for pair in "$NS_C:$IF_C:$IP_C" "$NS_S:$IF_S:$IP_S"; do
    ns="${pair%%:*}"; ifc="${pair#*:}"; ifc="${ifc%%:*}"; addr="${pair##*:}"
    nsx "$ns" sysctl -qw net.ipv6.conf.all.disable_ipv6=1 || true
    nsx "$ns" ip link set lo up
    nsx "$ns" ip link set "$ifc" mtu "$mtu"
    nsx "$ns" ip addr add "$addr" dev "$ifc"
    nsx "$ns" ip link set "$ifc" up
    disable_offloads "$ns" "$ifc"
    nsx "$ns" tc qdisc replace dev "$ifc" root netem \
      delay "${delay}ms" "${jitter}ms" loss "${loss}%" rate "${rate}kbit" limit "$limit"
    log "$ns/$ifc: mtu=$mtu netem delay=${delay}ms jitter=${jitter}ms loss=${loss}% rate=${rate}kbit"
  done
  nsx "$NS_C" ping -c1 -W2 10.200.1.2 >/dev/null || die "namespace link not reachable"
  log "profile '$prof' up"
}

status() {
  ip netns list || true
  local ns ifc
  for pair in "$NS_C:$IF_C" "$NS_S:$IF_S"; do
    ns="${pair%%:*}"; ifc="${pair##*:}"
    ip netns list 2>/dev/null | awk '{print $1}' | grep -qx "$ns" || continue
    nsx "$ns" ip -br addr show dev "$ifc" || true
    nsx "$ns" tc -s qdisc show dev "$ifc" || true
  done
}

cmd="${1:-}"; shift || true
case "$cmd" in
  up)     require_root; require_tools; [ $# -ge 1 ] || die "usage: up <profile>"; up "$1" ;;
  down)   require_root; down ;;
  status) status ;;
  run)
    require_root; require_tools
    [ $# -ge 1 ] || die "usage: run <profile> -- <cmd...>"
    prof="$1"; shift
    [ "${1:-}" = "--" ] && shift
    [ $# -ge 1 ] || die "no command given"
    trap 'rc=$?; down; exit $rc' EXIT
    trap 'exit 130' INT TERM
    up "$prof"
    set +e; "$@"; rc=$?; set -e
    log "command exited rc=$rc"
    exit "$rc"
    ;;
  *) die "usage: $0 {up <profile>|down|status|run <profile> -- <cmd...>}" ;;
esac
