"""Sandbox runner for executing a target repository's build and tests.

Backends:
- "docker" (default for remediation): container with no network, read-only
  root filesystem, all capabilities dropped, no-new-privileges, pid/memory/CPU
  limits, a size-limited /tmp, running as the invoking user. The tree is
  mounted read-write at /work, so always pass a disposable copy.
- "none": plain subprocess with a timeout. NOT isolated; results carry
  isolated=False, and the remediation orchestrator refuses them unless the
  operator explicitly allows unsandboxed runs.

Commands are argv lists only, never shell strings.
"""
from __future__ import annotations

import os
import secrets
import shutil
import subprocess
from dataclasses import dataclass


@dataclass(frozen=True)
class SandboxResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool
    isolated: bool
    backend: str

    @property
    def passed(self) -> bool:
        return self.returncode == 0 and not self.timed_out


@dataclass(frozen=True)
class SandboxLimits:
    timeout_s: int = 600
    memory: str = "2g"
    cpus: str = "2"
    pids: int = 512
    tmp_size: str = "512m"


def docker_available() -> bool:
    if not shutil.which("docker"):
        return False
    try:
        return subprocess.run(["docker", "info", "--format", "{{.ServerVersion}}"], capture_output=True,
                              timeout=15, check=False).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def docker_argv(tree: str, image: str, cmd: list[str], limits: SandboxLimits, name: str) -> list[str]:
    tree = os.path.abspath(tree)
    argv = ["docker", "run", "--rm", "--name", name,
            "--network", "none",
            "--read-only",
            "--tmpfs", f"/tmp:rw,nosuid,size={limits.tmp_size}",
            "--cap-drop", "ALL",
            "--security-opt", "no-new-privileges",
            "--pids-limit", str(limits.pids),
            "--memory", limits.memory,
            "--cpus", limits.cpus,
            "-e", "HOME=/tmp",
            "-v", f"{tree}:/work:rw",
            "-w", "/work"]
    if hasattr(os, "getuid"):
        argv += ["--user", f"{os.getuid()}:{os.getgid()}"]
    return argv + [image, *cmd]


class SandboxRunner:
    def __init__(self, backend: str = "docker", image: str = "python:3.12-slim-bookworm",
                 limits: SandboxLimits | None = None):
        if backend not in ("docker", "none"):
            raise ValueError("backend must be 'docker' or 'none'")
        self.backend, self.image, self.limits = backend, image, limits or SandboxLimits()

    def run(self, tree: str, cmd: list[str]) -> SandboxResult:
        if isinstance(cmd, str) or not cmd:
            raise TypeError("cmd must be a non-empty argv list")
        name = f"aegis-sbx-{secrets.token_hex(6)}"
        if self.backend == "docker":
            argv, cwd = docker_argv(tree, self.image, cmd, self.limits, name), None
        else:
            argv, cwd = cmd, tree
        try:
            r = subprocess.run(argv, cwd=cwd, capture_output=True, text=True, timeout=self.limits.timeout_s, check=False)
            return SandboxResult(r.returncode, r.stdout[-20000:], r.stderr[-20000:], False,
                                 self.backend == "docker", self.backend)
        except subprocess.TimeoutExpired as e:
            if self.backend == "docker":
                # Killing the docker CLI does not stop the container; kill it by name (--rm then removes it).
                subprocess.run(["docker", "kill", name], capture_output=True, timeout=30, check=False)
            out = (e.stdout or b"")[-20000:] if isinstance(e.stdout, bytes) else (e.stdout or "")[-20000:]
            return SandboxResult(124, out if isinstance(out, str) else out.decode(errors="replace"), "timeout",
                                 True, self.backend == "docker", self.backend)
