# Sandbox image for Python remediation runs: tests execute with --network none,
# so the test runner and the approved PQC libraries must already be present.
# The target repository's own dependencies are NOT baked in: `aegis remediate` resolves them first in this same
# image (network on, wheels only, repo not mounted) into a cache that the offline test run mounts read-only.
# A dependency pinned by the repository (e.g. cryptography) takes precedence over the version installed here.
# Build: docker build -f docker/sandbox-python.Dockerfile -t aegis-sandbox-python .
# Use:   aegis remediate <repo> --out out --image aegis-sandbox-python
FROM python:3.12-slim-bookworm
RUN pip install --no-cache-dir pytest==9.2.0 cryptography==50.0.2 pqcrypto==1.0.0
RUN useradd --create-home --uid 10001 sandbox
USER sandbox
