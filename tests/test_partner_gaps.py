"""Partner-deployment defaults: sandbox image, packaged Dockerfile, clear extras errors."""
import pathlib
import types

import pytest

from aegis import __version__, sandbox_image
from aegis.sandbox import SandboxRunner

ROOT = pathlib.Path(__file__).parent.parent


def test_default_image_is_the_signed_versioned_image(monkeypatch):
    monkeypatch.delenv("AEGIS_SANDBOX_IMAGE", raising=False)
    assert sandbox_image.default_image() == f"ghcr.io/exocognosis/aegis-sandbox-python:{__version__}"
    assert SandboxRunner().image == sandbox_image.default_image()
    monkeypatch.setenv("AEGIS_SANDBOX_IMAGE", "registry.internal/aegis-sandbox@sha256:" + "a" * 64)
    assert SandboxRunner().image.startswith("registry.internal/")
    assert SandboxRunner(image="x:y").image == "x:y"


def test_packaged_dockerfile_matches_repo_copy():
    assert sandbox_image.dockerfile_text() == (ROOT / sandbox_image.DOCKERFILE_REL).read_text()
    assert "COPY" not in sandbox_image.dockerfile_text()  # builds from stdin with no context


def test_python_sandbox_image_has_git():
    flat = (ROOT / sandbox_image.DOCKERFILE_REL).read_text().replace("\\\n", " ")
    git_runs = [line for line in flat.splitlines()
                if line.startswith("RUN ") and "apt-get install -y --no-install-recommends git" in line
                and "rm -rf /var/lib/apt/lists/*" in line]
    assert git_runs, "sandbox image must install git (real repo test suites call it)"
    assert flat.index(git_runs[0]) < flat.index("USER sandbox")


def test_missing_image_hold_names_the_fix(monkeypatch):
    import subprocess
    calls = []

    def fake_run(argv, **kw):
        calls.append(argv)
        return types.SimpleNamespace(returncode=1, stdout="", stderr="")
    monkeypatch.setattr(subprocess, "run", fake_run)
    from aegis.deps import ResolveError
    with pytest.raises(ResolveError) as e:
        SandboxRunner(image="nope:1").image_id()
    assert "aegis sandbox build" in str(e.value) and "AEGIS_SANDBOX_IMAGE" in str(e.value)


def test_missing_anthropic_sdk_is_a_clear_error(monkeypatch):
    import builtins
    from aegis import cli
    real = builtins.__import__

    def fake(name, *a, **k):
        if name == "anthropic":
            raise ImportError("No module named 'anthropic'")
        return real(name, *a, **k)
    monkeypatch.setattr(builtins, "__import__", fake)
    args = types.SimpleNamespace(provider="bedrock", model=None, region=None, project=None, no_fallbacks=False,
                                 base_url=None)
    with pytest.raises(SystemExit) as e:
        cli._make_port(args)
    assert "aegis-pqc[agents]" in str(e.value)


def test_sandbox_show(capsys, monkeypatch):
    from aegis.cli import main
    monkeypatch.setenv("AEGIS_SANDBOX_IMAGE", "mirror/x:1")
    assert main(["sandbox", "show"]) == 0 and capsys.readouterr().out.strip() == "mirror/x:1"
