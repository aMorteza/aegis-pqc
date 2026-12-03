#!/usr/bin/env bash
# Build aegis-offline-<version>-linux-<arch>-py<X.Y>.tar.gz for networks that block package downloads.
# Run on a connected build host (Linux or macOS, bash 3.2+). The bundle installs with no network:
#
#   wheelhouse/            the aegis-pqc wheel + every pinned dependency, binary wheels for the target platform only
#   constraints.txt        name==version of every wheel in the wheelhouse
#   extra-requirements.txt optional extra requirements (--with)
#   images/*.tar           optional: scanner + sandbox images (docker save), with images.txt
#   MANIFEST               version, target platform, source commit
#   install.sh             verifies SHA256SUMS, then pip install --no-index ... and docker load
#   SHA256SUMS             sha256 of every other file
#
# Examples:
#   tools/make-offline-bundle.sh                                   # host arch, Python 3.12, no images
#   tools/make-offline-bundle.sh --arch x86_64 --python-version 3.11
#   tools/make-offline-bundle.sh --images build                    # also build + save both images
#   tools/make-offline-bundle.sh --images pull --wheel dist/aegis_pqc-0.10.0-py3-none-any.whl
#                                       # release artifacts: verified wheel + cosign-verified GHCR images
# See docs/OFFLINE-INSTALL.md.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: tools/make-offline-bundle.sh [options]

  --arch ARCH             x86_64 | aarch64 (default: build host's arch)
  --python-version X.Y    target CPython version, 3.11 or 3.12 (default: 3.12)
  --glibc X.Y             oldest target glibc; manylinux wheels up to this are accepted (default: 2.34,
                          the minimum the pqcrypto 1.0.0 wheels need)
  --wheel PATH            use this aegis-pqc wheel (e.g. the Sigstore-verified release wheel) instead of
                          building one from this checkout
  --with SPEC             extra requirement to add to the wheelhouse and install, e.g. 'anthropic[bedrock]'
                          or 'boto3' (repeatable)
  --images MODE           none (default) | build (docker buildx from this checkout) |
                          pull (ghcr.io/exocognosis/*:<version>, cosign-verified before saving)
  --image-tag TAG         image tag (default: <version> for pull, <version>-local for build)
  --no-verify             with --images pull: skip cosign verification (not recommended; recorded in MANIFEST)
  --out DIR               output directory (default: dist)
  --python PATH           build-host interpreter that runs pip (default: $PYTHON or python3)
EOF
}

die() { echo "make-offline-bundle: $*" >&2; exit 1; }
log() { echo "make-offline-bundle: $*" >&2; }

ROOT=$(cd "$(dirname "$0")/.." && pwd)
REGISTRY=ghcr.io/exocognosis
SCANNER_REPO=$REGISTRY/aegis-pqc
SANDBOX_REPO=$REGISTRY/aegis-sandbox-python
SIGNER_WORKFLOW="https://github.com/exocognosis/aegis-pqc/.github/workflows/container.yml"
OIDC_ISSUER="https://token.actions.githubusercontent.com"

ARCH=$(uname -m)
PYVER=3.12
GLIBC=2.34
WHEEL=""
WITH=()
IMAGES=none
IMAGE_TAG=""
VERIFY=1
OUT=dist
PY_BIN=${PYTHON:-python3}

while [ $# -gt 0 ]; do
  case "$1" in
    --arch) ARCH=${2:?}; shift 2 ;;
    --python-version) PYVER=${2:?}; shift 2 ;;
    --glibc) GLIBC=${2:?}; shift 2 ;;
    --wheel) WHEEL=${2:?}; shift 2 ;;
    --with) WITH+=("${2:?}"); shift 2 ;;
    --images) IMAGES=${2:?}; shift 2 ;;
    --image-tag) IMAGE_TAG=${2:?}; shift 2 ;;
    --no-verify) VERIFY=0; shift ;;
    --out) OUT=${2:?}; shift 2 ;;
    --python) PY_BIN=${2:?}; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) usage >&2; die "unknown argument: $1" ;;
  esac
done

case "$ARCH" in
  x86_64|amd64) ARCH=x86_64; DOCKER_PLATFORM=linux/amd64 ;;
  aarch64|arm64) ARCH=aarch64; DOCKER_PLATFORM=linux/arm64 ;;
  *) die "unsupported --arch $ARCH (x86_64 or aarch64)" ;;
esac
case "$PYVER" in 3.11|3.12) ;; *) die "unsupported --python-version $PYVER (3.11 or 3.12)" ;; esac
case "$GLIBC" in 2.[0-9]|2.[0-9][0-9]) ;; *) die "bad --glibc $GLIBC" ;; esac
case "$IMAGES" in none|build|pull) ;; *) die "--images must be none, build or pull" ;; esac
[ "$VERIFY" = 1 ] || [ "$IMAGES" = pull ] || die "--no-verify only applies to --images pull"
command -v "$PY_BIN" >/dev/null 2>&1 || die "python not found: $PY_BIN"

if command -v sha256sum >/dev/null 2>&1; then SHA256=(sha256sum)
elif command -v shasum >/dev/null 2>&1; then SHA256=(shasum -a 256)
else die "need sha256sum or shasum"; fi

VERSION=$(sed -n 's/^__version__ = "\(.*\)"$/\1/p' "$ROOT/aegis/__init__.py")
[ -n "$VERSION" ] || die "could not read __version__ from aegis/__init__.py"
# Locally built images get a -local suffix so they are never mistaken for the signed GHCR release images.
if [ -z "$IMAGE_TAG" ]; then
  if [ "$IMAGES" = build ]; then IMAGE_TAG="$VERSION-local"; else IMAGE_TAG=$VERSION; fi
fi
PLATFORM="linux-$ARCH-py$PYVER"
NAME="aegis-offline-$VERSION-$PLATFORM"

WORK=$(mktemp -d "${TMPDIR:-/tmp}/aegis-bundle.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
STAGE="$WORK/$NAME"
mkdir -p "$STAGE/wheelhouse" "$WORK/aegis-wheel"

# --- aegis wheel ---------------------------------------------------------------------------------------------------
if [ -n "$WHEEL" ]; then
  [ -f "$WHEEL" ] || die "--wheel $WHEEL not found"
  case "$(basename "$WHEEL")" in aegis_pqc-"$VERSION"-py3-none-any.whl) ;;
    *) die "--wheel must be aegis_pqc-$VERSION-py3-none-any.whl (this checkout is $VERSION)" ;; esac
  cp "$WHEEL" "$WORK/aegis-wheel/"
  WHEEL_SOURCE="provided: $(basename "$WHEEL")"
else
  log "building the aegis-pqc $VERSION wheel from $ROOT"
  "$PY_BIN" -m pip wheel --quiet --disable-pip-version-check --no-deps --wheel-dir "$WORK/aegis-wheel" "$ROOT"
  WHEEL_SOURCE="built from checkout"
fi
AEGIS_WHL=$(ls "$WORK"/aegis-wheel/aegis_pqc-"$VERSION"-py3-none-any.whl 2>/dev/null) || die "aegis wheel was not produced"

# --- wheelhouse ------------------------------------------------------------------------------------------------------
# Pins: requirements.txt (scanner) + requirements-agents.txt (remediation agents) as constraints.
grep -hv '^[[:space:]]*#' "$ROOT/requirements.txt" "$ROOT/requirements-agents.txt" | grep -v '^[[:space:]]*$' \
  > "$WORK/pins.txt"

# pip does not expand an explicit --platform to older manylinux tags, so list every glibc up to --glibc.
PLATS=()
minor=${GLIBC#2.}
while [ "$minor" -ge 17 ]; do PLATS+=(--platform "manylinux_2_${minor}_$ARCH"); minor=$((minor - 1)); done
PLATS+=(--platform "manylinux2014_$ARCH")
if [ "$ARCH" = x86_64 ]; then
  PLATS+=(--platform manylinux_2_12_x86_64 --platform manylinux2010_x86_64
          --platform manylinux_2_5_x86_64 --platform manylinux1_x86_64)
fi

: > "$STAGE/extra-requirements.txt"
for spec in ${WITH[@]+"${WITH[@]}"}; do printf '%s\n' "$spec" >> "$STAGE/extra-requirements.txt"; done

log "downloading wheels for $PLATFORM (glibc >= $GLIBC)"
"$PY_BIN" -m pip download --quiet --disable-pip-version-check --only-binary=:all: \
  --implementation cp --python-version "$PYVER" "${PLATS[@]}" \
  --dest "$STAGE/wheelhouse" -c "$WORK/pins.txt" \
  "${AEGIS_WHL}[agents]" ${WITH[@]+"${WITH[@]}"} \
  || die "pip download failed: some dependency has no binary wheel for $PLATFORM / glibc $GLIBC"
cp "$AEGIS_WHL" "$STAGE/wheelhouse/"   # pip may not copy a local file into --dest

for f in "$STAGE"/wheelhouse/*; do
  case "$f" in *.whl) ;; *) die "non-wheel file in wheelhouse: $(basename "$f")" ;; esac
done
# name==version for every wheel (wheel names are already normalized: name-version-tags.whl).
for f in "$STAGE"/wheelhouse/*.whl; do
  b=$(basename "$f" .whl); n=${b%%-*}; rest=${b#*-}; v=${rest%%-*}
  echo "$n==$v"
done | LC_ALL=C sort -u > "$STAGE/constraints.txt"
log "wheelhouse: $(wc -l < "$STAGE/constraints.txt" | tr -d ' ') packages"

# --- images ----------------------------------------------------------------------------------------------------------
if [ "$IMAGES" != none ]; then
  command -v docker >/dev/null 2>&1 || die "--images $IMAGES needs docker"
  mkdir -p "$STAGE/images"
  : > "$STAGE/images.txt"
  save_args=()
  if docker image save --help 2>/dev/null | grep -q -- '--platform'; then save_args=(--platform "$DOCKER_PLATFORM"); fi
  for pair in "aegis-pqc:Dockerfile:$SCANNER_REPO" "aegis-sandbox-python:docker/sandbox-python.Dockerfile:$SANDBOX_REPO"; do
    short=${pair%%:*}; rest=${pair#*:}; dockerfile=${rest%%:*}; repo=${rest#*:}
    ref="$repo:$IMAGE_TAG"
    if [ "$IMAGES" = build ]; then
      log "building $ref for $DOCKER_PLATFORM"
      docker buildx build --quiet --platform "$DOCKER_PLATFORM" --load -f "$ROOT/$dockerfile" -t "$ref" "$ROOT" >/dev/null
      source_digest="built locally from $(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo checkout)"
    else
      log "pulling $ref for $DOCKER_PLATFORM"
      docker pull --quiet --platform "$DOCKER_PLATFORM" "$ref" >/dev/null
      source_digest=$(docker image inspect --format '{{index .RepoDigests 0}}' "$ref") || die "no registry digest for $ref"
      case "$source_digest" in "$repo@sha256:"*) ;; *) die "unexpected digest for $ref: $source_digest" ;; esac
      if [ "$VERIFY" = 1 ]; then
        command -v cosign >/dev/null 2>&1 || die "cosign is required to verify pulled images (or pass --no-verify)"
        log "cosign verify $source_digest"
        cosign verify "$source_digest" \
          --certificate-identity "$SIGNER_WORKFLOW@refs/tags/v$IMAGE_TAG" \
          --certificate-oidc-issuer "$OIDC_ISSUER" >/dev/null || die "cosign verification FAILED for $source_digest"
      else
        log "WARNING: --no-verify: $source_digest is NOT signature-checked"
      fi
    fi
    image_id=$(docker image inspect --format '{{.Id}}' "$ref")
    docker image save ${save_args[@]+"${save_args[@]}"} -o "$STAGE/images/$short.tar" "$ref"
    printf '%s %s %s\n' "$ref" "$image_id" "$source_digest" >> "$STAGE/images.txt"
  done
fi

# --- manifest, installer, checksums ---------------------------------------------------------------------------------
{
  echo "name=aegis-pqc"
  echo "version=$VERSION"
  echo "os=linux"
  echo "arch=$ARCH"
  echo "python=$PYVER"
  echo "glibc_min=$GLIBC"
  echo "wheel=$WHEEL_SOURCE"
  echo "images=$IMAGES"
  [ "$IMAGES" = pull ] && echo "images_cosign_verified=$([ "$VERIFY" = 1 ] && echo yes || echo NO)"
  echo "source_commit=$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"
  echo "created=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
} > "$STAGE/MANIFEST"
cp "$ROOT/tools/offline-install.sh" "$STAGE/install.sh"
chmod 0755 "$STAGE/install.sh"

( cd "$STAGE" && find . -type f | sed 's|^\./||' | LC_ALL=C sort | while IFS= read -r f; do
    "${SHA256[@]}" "$f"
  done ) > "$WORK/SHA256SUMS"
mv "$WORK/SHA256SUMS" "$STAGE/SHA256SUMS"

mkdir -p "$OUT"
OUT=$(cd "$OUT" && pwd)
# macOS (bsdtar): no ._* AppleDouble files (install.sh would reject them as unlisted) and no xattr headers.
tar_args=()
if tar --version 2>/dev/null | grep -q bsdtar; then tar_args=(--no-mac-metadata --no-xattrs); fi
COPYFILE_DISABLE=1 tar ${tar_args[@]+"${tar_args[@]}"} -C "$WORK" -czf "$OUT/$NAME.tar.gz" "$NAME"
( cd "$OUT" && "${SHA256[@]}" "$NAME.tar.gz" > "$NAME.tar.gz.sha256" )
log "wrote $OUT/$NAME.tar.gz ($(du -h "$OUT/$NAME.tar.gz" | cut -f1 | tr -d ' '))"
log "sha256: $(cut -d' ' -f1 "$OUT/$NAME.tar.gz.sha256")  (send this hash to the receiving side out of band)"
echo "$OUT/$NAME.tar.gz"
