#!/bin/sh
# One unattended invocation: scan -> plan -> agent explores and proposes patch + tests -> gates -> attest.
# Needs the shim (claude_cli_shim.py) listening on 127.0.0.1:8765.
set -u
RUN="$(cd "$(dirname "$0")" && pwd)"; cd "$RUN"; . ./env.sh
date -u +%FT%TZ > run-started-utc.txt
venv/bin/python -m aegis remediate ws/agent-link --out out --agent-loop --tool-mode json \
  --provider openai-compat --base-url http://127.0.0.1:8765/v1 --model claude-opus-5-5 \
  --sandbox docker --image aegis-sandbox-python:local
echo "rc=$?" > run-rc.txt
date -u +%FT%TZ > run-finished-utc.txt
