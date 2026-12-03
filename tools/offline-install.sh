#!/bin/sh
# Offline installer shipped as install.sh inside an aegis-offline-<version>-<platform>.tar.gz bundle
# (built by tools/make-offline-bundle.sh). It never touches the network:
#   1. verifies every file against SHA256SUMS and refuses files that are not listed;
#   2. pip install --no-index --find-links wheelhouse aegis-pqc[agents]==<bundle version>;
#   3. docker load for each image in images/ (if the bundle has any).
# POSIX sh (works under dash). See docs/OFFLINE-INSTALL.md.
set -eu

usage() {
  cat <<'EOF'
Usage: sh install.sh [--venv DIR] [--python PYTHON] [--no-images | --images-only]

  --venv DIR      create a virtual environment in DIR and install into it (recommended)
  --python PATH   interpreter to install with or to create the venv from (default: $PYTHON or python3)
  --no-images     do not docker load the images in images/
  --images-only   only verify the bundle and docker load the images (no Python install)
EOF
}

die() { echo "install.sh: $*" >&2; exit 1; }

PY_BIN=${PYTHON:-python3}
VENV=""
DO_PY=1
DO_IMAGES=1
while [ $# -gt 0 ]; do
  case "$1" in
    --venv) [ $# -ge 2 ] || die "--venv needs a directory"; VENV=$2; shift 2 ;;
    --python) [ $# -ge 2 ] || die "--python needs a path"; PY_BIN=$2; shift 2 ;;
    --no-images) DO_IMAGES=0; shift ;;
    --images-only) DO_PY=0; shift ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument: $1" ;;
  esac
done
[ "$DO_PY" = 1 ] || [ "$DO_IMAGES" = 1 ] || die "--no-images and --images-only together leave nothing to do"

here=$(cd "$(dirname "$0")" && pwd)
cd "$here"
[ -f SHA256SUMS ] || die "SHA256SUMS missing: not an Aegis offline bundle, or it is incomplete"
[ -f MANIFEST ] || die "MANIFEST missing"

# --- 1. Integrity ------------------------------------------------------------------------------------------------
if command -v sha256sum >/dev/null 2>&1; then
  sha_check() { sha256sum -c --quiet SHA256SUMS; }
elif command -v shasum >/dev/null 2>&1; then
  sha_check() { shasum -a 256 -c --quiet SHA256SUMS; }
else
  die "need sha256sum or shasum to verify the bundle"
fi
sha_check || die "checksum verification FAILED; do not use this bundle"

tmp=$(mktemp -d "${TMPDIR:-/tmp}/aegis-install.XXXXXX")
trap 'rm -rf "$tmp"' EXIT HUP INT TERM
find . -type f ! -path ./SHA256SUMS | sed 's|^\./||' | LC_ALL=C sort > "$tmp/present"
sed 's/^[0-9a-f]\{64\}  //' SHA256SUMS | LC_ALL=C sort > "$tmp/listed"
if ! cmp -s "$tmp/present" "$tmp/listed"; then
  echo "files present but not covered by SHA256SUMS (or listed but missing):" >&2
  diff "$tmp/listed" "$tmp/present" >&2 || true
  die "bundle contents do not match SHA256SUMS"
fi
echo "install.sh: all $(wc -l < "$tmp/listed" | tr -d ' ') files match SHA256SUMS"

field() { sed -n "s/^$1=//p" MANIFEST | head -n 1; }
VERSION=$(field version)
BUNDLE_PY=$(field python)
BUNDLE_ARCH=$(field arch)
[ -n "$VERSION" ] && [ -n "$BUNDLE_PY" ] && [ -n "$BUNDLE_ARCH" ] || die "MANIFEST is incomplete"

# --- 2. Python package -------------------------------------------------------------------------------------------
if [ "$DO_PY" = 1 ]; then
  case "$(uname -m)" in
    x86_64|amd64) host_arch=x86_64 ;;
    aarch64|arm64) host_arch=aarch64 ;;
    *) host_arch=$(uname -m) ;;
  esac
  [ "$(uname -s)" = Linux ] || die "this bundle contains Linux wheels; host is $(uname -s)"
  [ "$host_arch" = "$BUNDLE_ARCH" ] || die "bundle is for $BUNDLE_ARCH, host is $host_arch"
  command -v "$PY_BIN" >/dev/null 2>&1 || die "python not found: $PY_BIN (use --python)"
  if [ -n "$VENV" ]; then
    "$PY_BIN" -m venv "$VENV" || die "could not create venv $VENV (on Debian/Ubuntu: install python3-venv)"
    PY_BIN="$VENV/bin/python"
  fi
  host_py=$("$PY_BIN" -c 'import sys; print("%d.%d" % sys.version_info[:2])')
  [ "$host_py" = "$BUNDLE_PY" ] || die "bundle is for Python $BUNDLE_PY, $PY_BIN is Python $host_py"

  set -- "aegis-pqc[agents]==$VERSION"
  [ -s extra-requirements.txt ] && set -- "$@" -r extra-requirements.txt
  echo "install.sh: installing aegis-pqc $VERSION from the bundled wheelhouse (no index)"
  PIP_CONFIG_FILE=/dev/null PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_INPUT=1 \
    "$PY_BIN" -m pip install --no-index --find-links "$here/wheelhouse" --only-binary=:all: \
      -c "$here/constraints.txt" "$@"
  "$PY_BIN" -c 'import aegis; print("install.sh: aegis-pqc", aegis.__version__, "installed for", __import__("sys").executable)'
fi

# --- 3. Container images -----------------------------------------------------------------------------------------
if [ "$DO_IMAGES" = 1 ]; then
  if ls images/*.tar >/dev/null 2>&1; then
    command -v docker >/dev/null 2>&1 || die "bundle has images but docker is not installed (rerun with --no-images to skip them)"
    for t in images/*.tar; do
      echo "install.sh: docker load -i $t"
      docker load -i "$t" || die "docker load failed for $t"
    done
    echo "install.sh: loaded images (see images.txt for the source digests):"
    sed 's/^/  /' images.txt
  elif [ "$(field images)" != none ]; then
    die "MANIFEST says images=$(field images) but images/ has no image tarballs; the bundle is incomplete"
  elif [ "$DO_PY" = 0 ]; then
    die "--images-only given but this bundle has no images/"
  else
    echo "install.sh: bundle has no container images (built without --images)"
  fi
fi
echo "install.sh: done"
