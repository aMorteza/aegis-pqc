"""Sandbox runner tests. Docker-backed tests run where a Docker daemon is available (CI)."""
import sys

import pytest

from aegis.sandbox import SandboxLimits, SandboxRunner, docker_argv, docker_available

needs_docker = pytest.mark.skipif(not docker_available(), reason="Docker daemon not available")


def test_docker_argv_hardening(tmp_path):
    argv = docker_argv(str(tmp_path), "img:1", ["python", "-V"], SandboxLimits(), "aegis-sbx-test")
    s = " ".join(argv)
    for flag in ("--network none", "--read-only", "--cap-drop ALL", "--security-opt no-new-privileges",
                 "--pids-limit", "--memory", "--cpus", "--rm", "--name aegis-sbx-test"):
        assert flag in s, flag
    assert argv[-3:] == ["img:1", "python", "-V"]


def test_rejects_shell_strings(tmp_path):
    with pytest.raises(TypeError):
        SandboxRunner(backend="none").run(str(tmp_path), "echo hi; rm -rf /")


def test_none_backend_runs_but_is_marked_unisolated(tmp_path):
    r = SandboxRunner(backend="none").run(str(tmp_path), [sys.executable, "-c", "print('ok')"])
    assert r.passed and r.stdout.strip() == "ok" and r.isolated is False


def test_none_backend_timeout(tmp_path):
    r = SandboxRunner(backend="none", limits=SandboxLimits(timeout_s=1)).run(
        str(tmp_path), [sys.executable, "-c", "import time; time.sleep(5)"])
    assert r.timed_out and not r.passed


@needs_docker
def test_docker_blocks_network(tmp_path):
    code = ("import socket,sys\ntry:\n socket.create_connection(('1.1.1.1',53),timeout=3)\n sys.exit(0)\n"
            "except OSError:\n sys.exit(7)\n")
    r = SandboxRunner().run(str(tmp_path), ["python", "-c", code])
    assert r.isolated and r.returncode == 7


@needs_docker
def test_docker_root_is_read_only_but_work_and_tmp_writable(tmp_path):
    code = ("import sys\nopen('/work/ok','w').write('x'); open('/tmp/ok','w').write('x')\n"
            "try:\n open('/etc/pwned','w')\n sys.exit(0)\nexcept OSError:\n sys.exit(9)\n")
    r = SandboxRunner().run(str(tmp_path), ["python", "-c", code])
    assert r.returncode == 9 and (tmp_path / "ok").exists()


@needs_docker
def test_docker_timeout_kills_container(tmp_path):
    import subprocess
    r = SandboxRunner(limits=SandboxLimits(timeout_s=3)).run(str(tmp_path), ["python", "-c", "import time; time.sleep(60)"])
    assert r.timed_out
    ps = subprocess.run(["docker", "ps", "--filter", "name=aegis-sbx-", "-q"], capture_output=True, text=True, check=False)
    assert ps.stdout.strip() == ""
