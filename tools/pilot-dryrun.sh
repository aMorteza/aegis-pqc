#!/usr/bin/env bash
# Pilot dry run: the implementation partner's flow, end to end, with no model key and no internet after install.
#
#   build wheel -> install in a fresh venv -> keygen (temp AEGIS_HOME) -> scan a real git repository ->
#   remediate it under the default pilot scope from a recorded answer book, in the Docker sandbox ->
#   verify the signed bundle with the standalone verifier in an empty directory (pinned signer, pinned
#   scope, policy flags) -> export and verify a DSSE envelope.
#
# Usage: tools/pilot-dryrun.sh [--offline] [--wheelhouse DIR] [--keep] [--python PY] [--image TAG] [--fixture NAME]
#
#   --wheelhouse DIR  wheels for the build backend and every dependency. Without --offline, missing wheels are
#                     downloaded into it from your package index (the only step that uses the network); keep the
#                     directory and later runs can be fully offline.
#   --offline         never contact a package index: DIR must already hold every wheel.
#   --keep            keep the work directory (printed at the end) instead of deleting it.
#   --python PY       interpreter for the venvs (Python 3.11+; default: python3.12, python3.13, python3.11, python3).
#   --image TAG       sandbox image (default aegis-sandbox-python:local, built from docker/sandbox-python.Dockerfile).
#   --fixture NAME    remediation fixture whose before/ tree becomes the target (default token; must have an
#                     answer book in bench/qualification/2026-12-03-opus-5.5-in-app-cd/answers/).
#
# After the install step every command runs under a network guard: on macOS `sandbox-exec` denies outbound IP
# connections (the Docker socket is a Unix socket and still works); on Linux `unshare --net` is used when the Docker
# CLI still works inside it. Proxy variables point at a closed port in every case. The summary says which guard
# was active. Exit status is non-zero on any failed step.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
BOOK_ROOT="$REPO_ROOT/bench/qualification/2026-12-03-opus-5.5-in-app-cd/answers"
OFFLINE=0 KEEP=0 WHEELHOUSE="" PY="" IMAGE="aegis-sandbox-python:local" FIXTURE="token"
ANSWERS_MODEL="claude-opus-5-5"

while [ $# -gt 0 ]; do
  case "$1" in
    --offline) OFFLINE=1 ;;
    --keep) KEEP=1 ;;
    --wheelhouse) WHEELHOUSE="$2"; shift ;;
    --python) PY="$2"; shift ;;
    --image) IMAGE="$2"; shift ;;
    --fixture) FIXTURE="$2"; shift ;;
    -h|--help) sed -n '2,27p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

WORK="$(mktemp -d "${TMPDIR:-/tmp}/aegis-dryrun.XXXXXX")"; WORK="$(cd "$WORK" && pwd -P)"
cleanup() { if [ "$KEEP" = 1 ]; then echo "work directory kept: $WORK"; else rm -rf "$WORK"; fi; }
trap cleanup EXIT
LOG="$WORK/dryrun.log"; : > "$LOG"
STEPS=() T0=$(date +%s)

die() { echo "FAIL: $*" >&2; echo "  log: $LOG (kept)" >&2; KEEP=1; summary FAIL; exit 1; }
ok() { STEPS+=("PASS  $1"); echo "PASS  $1"; }
# run <label> <cmd...>: output goes to the log; on failure the tail is printed and the run stops.
run() {
  local label="$1"; shift
  echo "== $label: $*" >> "$LOG"
  if ! "$@" >> "$LOG" 2>&1; then STEPS+=("FAIL  $label"); tail -n 25 "$LOG" >&2; die "$label"; fi
}

summary() {
  local verdict="$1" dt=$(( $(date +%s) - T0 ))
  echo
  echo "================ Aegis-PQC pilot dry run: $verdict ================"
  [ ${#STEPS[@]} -eq 0 ] || printf '%s\n' "${STEPS[@]}"
  echo "----------------------------------------------------------------"
  echo "package          : ${PKG_VERSION:-?} (${WHEEL_NAME:-?}; ${INSTALL_SOURCE:-?})"
  echo "network guard    : ${GUARD_DESC:-not set up}"
  echo "target           : fixture ${FIXTURE}/before as a git repo, base commit ${BASE_COMMIT:-?}"
  echo "scan             : ${SCAN_LINE:-?}"
  echo "scope            : ${SCOPE_LINE:-?}"
  echo "model            : ${MODEL_LINE:-?}"
  echo "remediation      : ${ITEM_LINE:-?}"
  echo "signer           : ML-DSA-65 ${FP:-?}"
  echo "verifier         : ${VERIFY_LINE:-?}"
  echo "dsse             : ${DSSE_LINE:-?}"
  echo "elapsed          : ${dt}s"
  echo "================================================================"
}

# -- interpreter --------------------------------------------------------------------------------------------
if [ -z "$PY" ]; then
  for c in python3.12 python3.13 python3.11 python3; do command -v "$c" >/dev/null 2>&1 && { PY="$(command -v "$c")"; break; }; done
fi
[ -n "$PY" ] || die "no python3 found"
"$PY" -c 'import sys; sys.exit(sys.version_info < (3, 11))' || die "$PY is older than Python 3.11"
command -v docker >/dev/null || die "docker not found"
docker image inspect "$IMAGE" >/dev/null 2>&1 || die "sandbox image $IMAGE missing; build it (needs network once):
  docker build -f docker/sandbox-python.Dockerfile -t $IMAGE ."
BOOK="$BOOK_ROOT/$FIXTURE"; SRC_FIXTURE="$REPO_ROOT/tests/fixtures/remediation/$FIXTURE/before"
[ -d "$BOOK" ] && [ -d "$SRC_FIXTURE" ] || die "fixture $FIXTURE has no before/ tree or no answer book"
ok "prerequisites: $("$PY" -V 2>&1), docker $(docker version --format '{{.Server.Version}}' 2>/dev/null), image $IMAGE"

# -- 1. build the wheel (the only phase that may reach a package index) --------------------------------------
WHEELHOUSE="${WHEELHOUSE:-$WORK/wheelhouse}"; mkdir -p "$WHEELHOUSE"; WHEELHOUSE="$(cd "$WHEELHOUSE" && pwd -P)"
run "build venv" "$PY" -m venv "$WORK/buildenv"
BPIP=("$WORK/buildenv/bin/python" -m pip --disable-pip-version-check)
if [ "$OFFLINE" = 0 ]; then
  run "fetch build backend" "${BPIP[@]}" download -q -d "$WHEELHOUSE" "setuptools>=77"
fi
mkdir -p "$WORK/src"   # only what the wheel is built from: never builds inside the checkout
cp -R "$REPO_ROOT/aegis" "$REPO_ROOT/pyproject.toml" "$REPO_ROOT/README.md" "$REPO_ROOT/LICENSE" \
      "$REPO_ROOT/LICENSE-APACHE-2.0" "$REPO_ROOT/NOTICE" "$WORK/src/"
find "$WORK/src" -name __pycache__ -type d -prune -exec rm -rf {} +
run "build wheel" "${BPIP[@]}" wheel -q --no-deps --no-index --find-links "$WHEELHOUSE" -w "$WORK/dist" "$WORK/src"
WHEEL="$(ls "$WORK"/dist/aegis_pqc-*.whl)"; WHEEL_NAME="$(basename "$WHEEL")"
ok "build: $WHEEL_NAME"

# -- 2. install into a fresh venv ----------------------------------------------------------------------------
if [ "$OFFLINE" = 0 ]; then
  run "fetch dependencies" "${BPIP[@]}" download -q -d "$WHEELHOUSE" "aegis-pqc[agents] @ file://$WHEEL"
  INSTALL_SOURCE="wheelhouse filled from the package index"
else
  INSTALL_SOURCE="--offline: --no-index from the --wheelhouse directory"
fi
run "fresh venv" "$PY" -m venv "$WORK/venv"
run "install" env PIP_NO_INDEX=1 "$WORK/venv/bin/python" -m pip --disable-pip-version-check install -q \
    --no-index --find-links "$WHEELHOUSE" "${WHEEL}[agents]"
VPY="$WORK/venv/bin/python"; AEGIS="$WORK/venv/bin/aegis"
PKG_VERSION="$(cd "$WORK" && "$VPY" -I -c 'import aegis, os; print(aegis.__version__, os.path.dirname(aegis.__file__))')"
case "$PKG_VERSION" in *" $WORK/venv/"*) PKG_VERSION="aegis-pqc ${PKG_VERSION%% *} from the fresh venv" ;; *) die "aegis imported from outside the fresh venv: $PKG_VERSION" ;; esac
ok "install: aegis-pqc[agents] into a fresh venv"

# -- network guard for everything below -----------------------------------------------------------------------
export HTTP_PROXY=http://127.0.0.1:9 HTTPS_PROXY=http://127.0.0.1:9 ALL_PROXY=http://127.0.0.1:9
export http_proxy=$HTTP_PROXY https_proxy=$HTTPS_PROXY all_proxy=$ALL_PROXY NO_PROXY="" no_proxy="" PIP_NO_INDEX=1
unset ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN OPENAI_API_KEY AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN \
      AWS_PROFILE AEGIS_TRUSTED_KEYS AEGIS_SIGNER AEGIS_KMS_KEY_ID AEGIS_KMS_ALGORITHM 2>/dev/null || true
export AEGIS_HOME="$WORK/aegis-home" AEGIS_DEPS_CACHE="$WORK/deps-cache"
GUARD=() GUARD_DESC="proxy variables only (outbound connections not blocked at the OS level)"
SB_PROFILE='(version 1)(allow default)(deny network-outbound (remote ip))'
if [ "$(uname)" = Darwin ] && command -v sandbox-exec >/dev/null \
   && sandbox-exec -p "$SB_PROFILE" docker version >/dev/null 2>&1; then
  GUARD=(sandbox-exec -p "$SB_PROFILE"); GUARD_DESC="sandbox-exec: outbound IP denied"
elif command -v unshare >/dev/null && unshare --net --map-root-user docker version >/dev/null 2>&1; then
  GUARD=(unshare --net --map-root-user); GUARD_DESC="unshare --net: no network interfaces"
fi
g() { if [ ${#GUARD[@]} -gt 0 ]; then "${GUARD[@]}" "$@"; else "$@"; fi; }
if [ ${#GUARD[@]} -gt 0 ]; then
  if g "$VPY" -I -c 'import socket; socket.create_connection(("1.1.1.1", 443), 3)' >/dev/null 2>&1; then
    die "network guard did not block an outbound connection"
  fi
  GUARD_DESC="$GUARD_DESC (probe to 1.1.1.1:443 refused)"
fi
ok "network guard: $GUARD_DESC"

# -- 3. signing key ------------------------------------------------------------------------------------------
run "keygen" g "$AEGIS" keygen bundle
FP="$(g "$AEGIS" keygen --show | sed -n 's/^bundle key (ML-DSA-65) fingerprint: //p')"
[ ${#FP} -ge 16 ] || die "no bundle fingerprint from keygen --show"
ok "keygen: AEGIS_HOME=$AEGIS_HOME (temporary)"

# -- 4. target repository (a real git commit, so the base commit is real) --------------------------------------
TARGET="$WORK/target"; mkdir -p "$TARGET"; cp -R "$SRC_FIXTURE/." "$TARGET/"
run "git init" git -C "$TARGET" init -q
run "git add" git -C "$TARGET" add -A
run "git commit" git -C "$TARGET" -c user.name="aegis dry run" -c user.email=dryrun@example.invalid \
    -c commit.gpgsign=false commit -q -m "pilot dry-run target ($FIXTURE)"
BASE_COMMIT="$(git -C "$TARGET" rev-parse HEAD)"
ok "target: $FIXTURE/before committed as $BASE_COMMIT"

# -- 5. scan ---------------------------------------------------------------------------------------------------
run "scan" g "$AEGIS" scan "$TARGET" --out "$WORK/scan"
for f in inventory.json migration-plan.json REPORT.md aegis.sarif; do [ -s "$WORK/scan/$f" ] || die "scan wrote no $f"; done
SCAN_LINE="$("$VPY" -I - "$WORK/scan/inventory.json" "$WORK/scan/aegis.sarif" <<'PY'
import json, sys
i, s = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
print(f"{i['finding_count']} findings ({i['confirmed_count']} confirmed), {len(s['runs'][0]['results'])} SARIF results, "
      "REPORT.md + inventory + plan written")
PY
)"
ok "scan: $SCAN_LINE"

# -- 6. pilot scope ----------------------------------------------------------------------------------------------
read -r SCOPE_ID SCOPE_VER SCOPE_SHA3 < <(cd "$WORK" && "$VPY" -I -c 'from aegis import scope; s=scope.load(); print(s.id, s.version, s.sha3)')
grep -q "$SCOPE_SHA3" "$REPO_ROOT/docs/PILOT-SCOPE.md" || die "installed scope hash $SCOPE_SHA3 is not the one in docs/PILOT-SCOPE.md"
SCOPE_LINE="$SCOPE_ID@$SCOPE_VER sha3=$SCOPE_SHA3 (default pilot scope, not overridden; matches docs/PILOT-SCOPE.md)"
ok "scope: $SCOPE_ID@$SCOPE_VER"

# -- 7. remediate (answer book copied: a replay miss writes request files, never into bench/) ----------------------
cp -R "$BOOK" "$WORK/answers"
run "remediate" g "$AEGIS" remediate "$TARGET" --out "$WORK/remediation" --image "$IMAGE" \
    --answers "$WORK/answers" --answers-model "$ANSWERS_MODEL"
RUN="$WORK/remediation/remediation-run.json"
read -r ITEM ITEM_LINE < <("$VPY" -I - "$RUN" "$SCOPE_SHA3" <<'PY'
import json, sys
r = json.load(open(sys.argv[1]))
assert r["scope"]["sha3"] == sys.argv[2] and not r["scope"].get("overridden"), r["scope"]
assert r["sandbox"] == "docker", r["sandbox"]
assert len(r["items"]) == 1, [i["id"] for i in r["items"]]
it = r["items"][0]
assert it["verdict"] == "SHIP", it["verdict"]
g = it["gate"]
print(it["id"], f"{it['id']} {it['policy']} SHIP in the Docker sandbox after {it['attempts']} patch / {it['test_attempts']} test attempt(s); "
      f"mutation gate {g.get('killed')}/{g.get('total_mutants')} killed, {len(g.get('equivalent_mutants', []))} equivalent")
PY
)
MODEL_LINE="$("$VPY" -I -c 'import json,sys; m=json.load(open(sys.argv[1]))["model"]; print(m["provider"], "/", m["model_requested"], "(recorded answers, no API call)")' "$RUN")"
[ -z "$(find "$WORK/answers" -name '*.request.json' -newer "$RUN" 2>/dev/null)" ] || die "answer book replay asked for new answers"
ATT="$WORK/remediation/tree/.aegis/attestations/$ITEM.json"
[ -s "$ATT" ] || die "no attestation at $ATT"
ok "remediate: $ITEM_LINE"

# -- 8. standalone verification in an empty directory ------------------------------------------------------------
V="$WORK/verify"; mkdir -p "$V"
cp "$REPO_ROOT/tools/aegis-verify.py" "$ATT" "$V/"
POLICY=(--trust "$FP" --require-scope "$SCOPE_SHA3" --min-mutation-score 1.0 --min-mutants 1 --max-equivalent 0
        --base-commit "$BASE_COMMIT")
( cd "$V" && g "$VPY" -I aegis-verify.py bundle "$ITEM.json" "${POLICY[@]}" ) > "$V/verify.out" 2>&1 \
  || { cat "$V/verify.out" >&2; die "standalone verifier rejected the bundle"; }
tail -n 1 "$V/verify.out" | grep -qx VERIFIED || die "verifier did not print VERIFIED"
# The policy flags must bite: a wrong base commit and a foreign signer are both rejected.
( cd "$V" && g "$VPY" -I aegis-verify.py bundle "$ITEM.json" --trust "$FP" --require-scope "$SCOPE_SHA3" \
    --base-commit 0000000 ) >/dev/null 2>&1 && die "verifier accepted a wrong --base-commit"
( cd "$V" && g "$VPY" -I aegis-verify.py bundle "$ITEM.json" --trust "$(printf '0%.0s' {1..64})" ) >/dev/null 2>&1 \
  && die "verifier accepted an unpinned signer"
VERIFY_LINE="VERIFIED (aegis-verify.py alone in an empty dir; --trust, --require-scope, --min-mutation-score 1.0, --min-mutants 1, --max-equivalent 0, --base-commit); wrong base commit and foreign signer rejected"
ok "verify: bundle VERIFIED, negative checks rejected"

# -- 9. DSSE export and verification -------------------------------------------------------------------------------
run "export-dsse" g "$AEGIS" export-dsse "$ATT" --out "$V/$ITEM.dsse.json"
( cd "$V" && g "$AEGIS" verify-dsse "$ITEM.dsse.json" --trust "$FP" ) > "$V/dsse.out" 2>&1 \
  || { cat "$V/dsse.out" >&2; die "verify-dsse failed"; }
tail -n 1 "$V/dsse.out" | grep -qx VERIFIED || die "verify-dsse did not print VERIFIED"
DSSE_LINE="in-toto Statement v1 envelope exported and VERIFIED with --trust"
ok "dsse: exported and verified"

summary PASS
