#!/bin/sh
# Clean-environment setup for an unattended Aegis MCP run. No step needs a human.
# Usage: setup.sh <aegis-git-ref> <run-dir> [<target-url> <target-commit> [<target-name>]]
set -eu
REF="$1"; RUN="$2"
TARGET_URL="${3:-https://github.com/sneg55/airlock}"
TARGET_COMMIT="${4:-4663d54cbfa1fdd66305313e198e76b8de974d92}"
TARGET="${5:-$(basename "$TARGET_URL" .git)}"
PY="${PYTHON:-python3}"
mkdir -p "$RUN" && cd "$RUN" && RUN="$(pwd)"
git clone -q https://github.com/exocognosis/aegis-pqc aegis-src && git -C aegis-src checkout -q "$REF"
git -C aegis-src rev-parse HEAD > aegis-commit.txt
"$PY" -m venv venv && venv/bin/pip install -q -e "aegis-src[mcp]" > pip.log 2>&1
venv/bin/pip freeze > pip-freeze.txt
mkdir -p home && export AEGIS_HOME="$RUN/home"
venv/bin/python -m aegis keygen > keygen.txt 2>&1
venv/bin/python -c "import json,hashlib,base64,os;d=json.load(open(os.path.join(os.environ['AEGIS_HOME'],'aegis.key.json')));print(hashlib.sha3_256(base64.b64decode(d['public_key'])).hexdigest())" > signer-fingerprint.txt
(cd aegis-src && ../venv/bin/python -m aegis sandbox build) > sandbox-build.log 2>&1
docker image inspect aegis-sandbox-python:local --format '{{.Id}}' > sandbox-image-id.txt
mkdir -p ws && git clone -q "$TARGET_URL" ws/"$TARGET" && git -C ws/"$TARGET" checkout -q "$TARGET_COMMIT"
git -C ws/"$TARGET" remote get-url origin > target-origin.txt
cat > env.sh <<ENV
export AEGIS_HOME="$RUN/home"
export AEGIS_SANDBOX_IMAGE=aegis-sandbox-python:local
export TARGET="$TARGET"
ENV
echo "setup ok: aegis $(cat aegis-commit.txt) signer $(cat signer-fingerprint.txt)"
