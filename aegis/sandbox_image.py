"""The test sandbox image for remediation runs.

Default: the signed, published image for this Aegis version (`.github/workflows/container.yml` pushes and
cosign-signs it on every release tag). Override with `--image` or `AEGIS_SANDBOX_IMAGE`, for example to use a
partner-internal registry mirror pinned by digest, or a locally built image (`aegis sandbox build`).

A bare `python:*` image does NOT work: tests run with no network, so pytest and the approved PQC libraries must
already be in the image. The Dockerfile below is the same as `docker/sandbox-python.Dockerfile` (a test keeps them in
sync) and has no COPY, so it builds without a context directory."""
from __future__ import annotations

import os
import subprocess

from . import __version__

REGISTRY_IMAGE = "ghcr.io/exocognosis/aegis-sandbox-python"
LOCAL_TAG = "aegis-sandbox-python:local"
DOCKERFILE_REL = "docker/sandbox-python.Dockerfile"


def default_image() -> str:
    return os.environ.get("AEGIS_SANDBOX_IMAGE") or f"{REGISTRY_IMAGE}:{__version__}"


def missing_image_hint(image: str) -> str:
    return (f"sandbox image {image} is not available locally and could not be pulled. Pull the signed image, "
            f"point AEGIS_SANDBOX_IMAGE / --image at a mirror, or build one with `aegis sandbox build` "
            f"(tag {LOCAL_TAG}). A bare python image cannot run the tests offline.")


def dockerfile_text() -> str:
    from importlib.resources import files
    return files("aegis").joinpath("data/sandbox-python.Dockerfile").read_text(encoding="utf-8")


def build(tag: str = LOCAL_TAG) -> int:
    """docker build from the packaged Dockerfile (stdin, no context). Returns the docker exit code."""
    r = subprocess.run(["docker", "build", "-t", tag, "-"], input=dockerfile_text(), text=True, check=False)
    return r.returncode
