# Sandbox image for Python remediation runs: tests execute with --network none,
# so the test runner and the approved PQC libraries must already be present.
# The target repository's own dependencies are NOT baked in: `aegis remediate` resolves them first in this same
# image (network on, wheels only, repo not mounted) into a cache that the offline test run mounts read-only.
# A dependency pinned by the repository (e.g. cryptography) takes precedence over the version installed here.
# Build: docker build -f docker/sandbox-python.Dockerfile -t aegis-sandbox-python .
# Use:   aegis remediate <repo> --out out --image aegis-sandbox-python
# Base pinned by multi-arch index digest (linux/amd64 + linux/arm64). Bump tag and digest together:
#   docker buildx imagetools inspect python:3.12-slim-bookworm
FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64
RUN pip install --no-cache-dir pytest==9.2.0 cryptography==50.0.2 pqcrypto==1.0.0
# git: real repository test suites call it (the base image ships without it).
RUN apt-get update && apt-get install -y --no-install-recommends git && rm -rf /var/lib/apt/lists/*
RUN useradd --create-home --uid 10001 sandbox
USER sandbox
