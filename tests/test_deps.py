"""Two-phase sandbox run: dependency resolve (network on, no repo code) then offline tests (C5).

Docker-backed tests run where a Docker daemon is available. Everything else uses the
`none` backend with a local file:// package index or a fake runner, so no network is used."""
import base64
import hashlib
import json
import os
import shutil
import sys
import zipfile

import pytest

from aegis import deps as D
from aegis.sandbox import SandboxLimits, SandboxResult, SandboxRunner, docker_argv, docker_available, docker_resolve_argv

needs_docker = pytest.mark.skipif(not docker_available(), reason="Docker daemon not available")


# ------------------------------------------------------------ helpers

def write(root, rel, text):
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


def make_wheel(dist_dir, name="tinydep", version="1.0.0", body="VALUE = 42\n", requires=()):
    """A minimal valid pure-Python wheel; returns (filename, sha256 hex)."""
    files = {f"{name}/__init__.py": body.encode(),
             f"{name}-{version}.dist-info/METADATA": (f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"
                                                         + "".join(f"Requires-Dist: {r}\n" for r in requires)).encode(),
             f"{name}-{version}.dist-info/WHEEL": b"Wheel-Version: 1.0\nGenerator: aegis-test\nRoot-Is-Purelib: true\nTag: py3-none-any\n"}
    record = ""
    for path, data in files.items():
        dig = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode()
        record += f"{path},sha256={dig},{len(data)}\n"
    record += f"{name}-{version}.dist-info/RECORD,,\n"
    fname = f"{name}-{version}-py3-none-any.whl"
    os.makedirs(dist_dir, exist_ok=True)
    path = os.path.join(dist_dir, fname)
    with zipfile.ZipFile(path, "w") as z:
        for p, data in files.items():
            z.writestr(p, data)
        z.writestr(f"{name}-{version}.dist-info/RECORD", record)
    return fname, hashlib.sha256(open(path, "rb").read()).hexdigest()


@pytest.fixture
def local_index(tmp_path):
    """PEP 503 index on disk serving one wheel: (index_url, sha256)."""
    root = tmp_path / "index"
    fname, sha = make_wheel(str(root / "files"))
    write(root, "simple/tinydep/index.html", f'<html><body><a href="../../files/{fname}#sha256={sha}">{fname}</a></body></html>')
    write(root, "simple/index.html", '<html><body><a href="tinydep/">tinydep</a></body></html>')
    return (root / "simple").as_uri(), sha


class FakeRunner(SandboxRunner):
    """`none` backend whose resolve phase is simulated (writes a site and a pip report) and counted."""

    def __init__(self, fail=None):
        super().__init__(backend="none")
        self.resolves, self.runs, self.fail = [], [], fail

    def image_id(self):
        return "sha256:fakeimage"

    def resolve(self, staging, pip_args):
        self.resolves.append(list(pip_args))
        if self.fail:
            return SandboxResult(1, "", self.fail, False, False, "none")
        os.makedirs(os.path.join(staging, "site", "fakepkg"), exist_ok=True)
        with open(os.path.join(staging, "site", "fakepkg", "__init__.py"), "w") as fh:
            fh.write("X = 1\n")
        rep = {"install": [{"metadata": {"name": "Fake_Pkg", "version": "2.0"},
                            "download_info": {"archive_info": {"hashes": {"sha256": "ab" * 32}}}}]}
        with open(os.path.join(staging, "report.json"), "w") as fh:
            json.dump(rep, fh)
        return SandboxResult(0, "ok", "", False, False, "none")

    def run(self, tree, cmd, deps=None):
        self.runs.append(deps)
        return super().run(tree, cmd, deps=deps)


# ------------------------------------------------------------ argv: phase (a) has network, phase (b) does not

def test_resolve_argv_has_network_but_never_the_repo(tmp_path):
    argv = docker_resolve_argv(str(tmp_path / "staging"), "img@sha256:x", ["install", "-r", "/deps/in/requirements.txt"],
                               SandboxLimits(), "aegis-res-t")
    s = " ".join(argv)
    assert "--network bridge" in s and "--network none" not in s
    for flag in ("--read-only", "--cap-drop ALL", "--security-opt no-new-privileges", "--pids-limit", "--memory",
                 "--cpus", "--rm", "PIP_CONFIG_FILE=/dev/null"):
        assert flag in s, flag
    mounts = [argv[i + 1] for i, a in enumerate(argv) if a == "-v"]
    assert mounts == [f"{tmp_path / 'staging'}:/deps:rw"]
    assert ":/work" not in s
    if hasattr(os, "getuid"):
        assert f"--user {os.getuid()}:{os.getgid()}" in s
    assert argv[-7:] == ["img@sha256:x", "python", "-m", "pip", "install", "-r", "/deps/in/requirements.txt"]


def test_test_argv_with_deps_stays_offline_and_mounts_read_only(tmp_path):
    site = tmp_path / "cache" / "site"
    argv = docker_argv(str(tmp_path), "img:1", ["python", "-V"], SandboxLimits(), "aegis-sbx-t", deps_site=str(site))
    s = " ".join(argv)
    assert "--network none" in s and "--network bridge" not in s and "--read-only" in s
    assert f"{site}:/deps/site:ro" in s and "PYTHONPATH=/deps/site" in s
    if hasattr(os, "getuid"):
        assert "--user" in s
    assert argv[-3:] == ["img:1", "python", "-V"]


def test_test_argv_without_deps_is_unchanged(tmp_path):
    argv = docker_argv(str(tmp_path), "img:1", ["python", "-V"], SandboxLimits(), "n")
    assert "/deps" not in " ".join(argv) and "PYTHONPATH" not in " ".join(argv)


def test_pip_flags_are_wheels_only_and_hash_locked(tmp_path):
    write(tmp_path, "requirements.txt", f"six==1.16.0 --hash=sha256:{'a' * 64}\n")
    plan = D.plan_dependencies(str(tmp_path))
    argv = D.pip_argv(plan, D.DEFAULT_INDEX)
    assert plan.mode == "locked-hashes" and "--only-binary=:all:" in argv and "--isolated" in argv
    assert "--require-hashes" in argv and argv[argv.index("--index-url") + 1] == D.DEFAULT_INDEX
    # a hand-written hashed file is not a complete lock: pip must check the transitive set itself
    assert "--no-deps" not in argv
    write(tmp_path / "locked", "uv.lock", UV_LOCK)
    assert "--no-deps" in D.pip_argv(D.plan_dependencies(str(tmp_path / "locked")), D.DEFAULT_INDEX)


# ------------------------------------------------------------ manifests

def test_no_manifest_means_no_plan(tmp_path):
    write(tmp_path, "app.py", "x = 1\n")
    write(tmp_path, "setup.py", "raise SystemExit('never executed')\n")
    assert D.plan_dependencies(str(tmp_path)) is None


def test_requirements_modes_includes_and_skips(tmp_path):
    write(tmp_path, "requirements.txt", "requests==2.32.3  # http\n-r requirements/base.txt\n--prefer-binary\n")
    write(tmp_path, "requirements/base.txt", "idna==3.10 ; python_version >= '3.8'\n")
    write(tmp_path, "requirements-docs.txt", "sphinx\n")
    write(tmp_path, "requirements-docker.txt", "gunicorn==23.0.0\n")
    write(tmp_path, "requirements-dev.txt", "pytest>=8\n-c constraints.txt\n")
    write(tmp_path, "constraints.txt", "pluggy<2\n")
    plan = D.plan_dependencies(str(tmp_path))
    assert plan.mode == "unpinned-resolved" and "sphinx" not in plan.requirements and "gunicorn" in plan.requirements
    assert "idna==3.10 ; python_version >= '3.8'" in plan.requirements and "pytest>=8" in plan.requirements
    assert plan.constraints == "pluggy<2\n" and "-c" in D.pip_argv(plan, D.DEFAULT_INDEX)
    assert set(plan.sources) >= {"requirements.txt", "requirements/base.txt", "requirements-dev.txt", "constraints.txt"}
    (tmp_path / "requirements-dev.txt").unlink()
    assert D.plan_dependencies(str(tmp_path)).mode == "pinned"


@pytest.mark.parametrize("line,expect", [
    ("-e .", "not allowed"),
    ("--extra-index-url https://evil.example/simple", "not allowed"),
    ("--index-url=https://evil.example/simple", "not allowed"),
    ("-i https://evil.example/simple", "not allowed"),
    ("--find-links /tmp", "not allowed"),
    ("--trusted-host evil.example", "not allowed"),
    ("--no-binary :all:", "not allowed"),
    ("git+https://github.com/x/y.git", "direct URL/VCS"),
    ("pkg @ https://evil.example/pkg.whl", "direct URL/VCS"),
    ("./vendor/pkg", "local path"),
    ("-r ../../outside.txt", "outside the repository"),
    ("six==1.0 --install-option=--prefix=/x", "not allowed on a requirement line"),
])
def test_unsafe_requirement_lines_refused(tmp_path, line, expect):
    write(tmp_path, "requirements.txt", line + "\n")
    with pytest.raises(D.ManifestError, match=expect):
        D.plan_dependencies(str(tmp_path))


def test_partial_hashes_refused(tmp_path):
    write(tmp_path, "requirements.txt", f"six==1.16.0 \\\n    --hash=sha256:{'a' * 64}\nidna==3.10\n")
    with pytest.raises(D.ManifestError, match="partially hash-pinned"):
        D.plan_dependencies(str(tmp_path))


def test_pyproject_static_deps_extras_and_groups(tmp_path):
    write(tmp_path, "pyproject.toml", """
[project]
name = "x"
dependencies = ["attrs>=23"]
[project.optional-dependencies]
test = ["pytest>=8"]
docs = ["sphinx"]
[dependency-groups]
lint = ["ruff"]
dev = [{include-group = "lint"}, "hypothesis"]
""")
    plan = D.plan_dependencies(str(tmp_path))
    req = plan.requirements.splitlines()
    assert {"attrs>=23", "pytest>=8", "hypothesis", "ruff"} <= set(req) and "sphinx" not in req
    assert plan.sources == ("pyproject.toml",)


def test_dynamic_pyproject_deps_refused(tmp_path):
    write(tmp_path, "pyproject.toml", '[project]\nname = "x"\ndynamic = ["dependencies"]\n')
    with pytest.raises(D.ManifestError, match="dynamic"):
        D.plan_dependencies(str(tmp_path))


UV_LOCK = """
version = 1
[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }
dependencies = [{ name = "attrs" }, { name = "colorama", marker = "sys_platform == 'win32'" }]
[package.optional-dependencies]
test = [{ name = "pytest" }]

[[package]]
name = "attrs"
version = "24.2.0"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://x/attrs.tar.gz", hash = "sha256:%s" }
wheels = [{ url = "https://x/attrs.whl", hash = "sha256:%s" }]

[[package]]
name = "colorama"
version = "0.4.6"
source = { registry = "https://pypi.org/simple" }
wheels = [{ url = "https://x/colorama.whl", hash = "sha256:%s" }]

[[package]]
name = "pytest"
version = "8.3.3"
source = { registry = "https://pypi.org/simple" }
wheels = [{ url = "https://x/pytest.whl", hash = "sha256:%s" }]
""" % ("0" * 64, "1" * 64, "2" * 64, "3" * 64)


def test_uv_lock_skips_project_keeps_markers_and_wheel_hashes(tmp_path):
    write(tmp_path, "uv.lock", UV_LOCK)
    write(tmp_path, "requirements.txt", "ignored==1\n")  # the lock wins
    plan = D.plan_dependencies(str(tmp_path))
    lines = plan.requirements.splitlines()
    assert plan.mode == "locked-hashes" and plan.sources == ("uv.lock",)
    assert lines == [f"attrs==24.2.0 --hash=sha256:{'1' * 64}",
                     f"colorama==0.4.6 ; (sys_platform == 'win32') --hash=sha256:{'2' * 64}",
                     f"pytest==8.3.3 --hash=sha256:{'3' * 64}"]


@pytest.mark.parametrize("mutate,expect", [
    (lambda s: s.replace('source = { registry = "https://pypi.org/simple" }\nsdist', 'source = { git = "https://github.com/x/attrs" }\nsdist', 1), "git source"),
    (lambda s: s.replace('wheels = [{ url = "https://x/attrs.whl", hash = "sha256:%s" }]' % ("1" * 64), ""), "no wheel"),
])
def test_uv_lock_refusals(tmp_path, mutate, expect):
    write(tmp_path, "uv.lock", mutate(UV_LOCK))
    with pytest.raises(D.ManifestError, match=expect):
        D.plan_dependencies(str(tmp_path))


def test_poetry_lock(tmp_path):
    write(tmp_path, "poetry.lock", f"""
[[package]]
name = "requests"
version = "2.32.3"
optional = false
files = [{{file = "requests-2.32.3-py3-none-any.whl", hash = "sha256:{'4' * 64}"}},
         {{file = "requests-2.32.3.tar.gz", hash = "sha256:{'5' * 64}"}}]
[package.dependencies]
pywin32 = {{version = ">=300", markers = "sys_platform == \\"win32\\""}}

[[package]]
name = "pywin32"
version = "306"
optional = false
files = [{{file = "pywin32-306-cp312-cp312-win_amd64.whl", hash = "sha256:{'6' * 64}"}}]

[[package]]
name = "extra-only"
version = "1.0"
optional = true
files = []
""")
    lines = D.plan_dependencies(str(tmp_path)).requirements.splitlines()
    assert lines == [f"requests==2.32.3 --hash=sha256:{'4' * 64}",
                     f'pywin32==306 ; (sys_platform == "win32") --hash=sha256:{"6" * 64}']


def test_index_credentials_are_redacted():
    assert D.redact_url("https://user:s3cret@pkgs.example:8443/simple") == "https://pkgs.example:8443/simple"
    assert D.redact_url(D.DEFAULT_INDEX) == D.DEFAULT_INDEX


# ------------------------------------------------------------ phase (a) + cache

def test_cache_reuse_skips_resolve_and_detects_tampering(tmp_path):
    write(tmp_path / "repo", "requirements.txt", "fake-pkg==2.0\n")
    plan = D.plan_dependencies(str(tmp_path / "repo"))
    r = FakeRunner()
    first = D.resolve(plan, r, str(tmp_path / "cache"))
    assert not first.cached and len(r.resolves) == 1
    assert first.packages == [{"name": "fake-pkg", "version": "2.0", "hash": "sha256:" + "ab" * 32}]
    assert first.resolved_sha3 == hashlib.sha3_256(D.canonical_json(first.packages)).hexdigest()
    assert first.site_dir == str(tmp_path / "cache" / first.cache_key / "site")
    assert [p for p in os.listdir(tmp_path / "cache") if p.startswith(".staging")] == []

    second = D.resolve(plan, r, str(tmp_path / "cache"))
    assert second.cached and len(r.resolves) == 1 and second.resolved_sha3 == first.resolved_sha3

    # tampering with the cached site invalidates the entry: resolve runs again
    (tmp_path / "cache" / first.cache_key / "site" / "fakepkg" / "__init__.py").write_text("import os  # implant\n")
    third = D.resolve(plan, r, str(tmp_path / "cache"))
    assert not third.cached and len(r.resolves) == 2

    # a different manifest or index is a different key
    other = D.resolve(plan, r, str(tmp_path / "cache"), index_url="https://mirror.example/simple")
    assert other.cache_key != first.cache_key and len(r.resolves) == 3


def test_failed_resolve_raises_with_redacted_reason(tmp_path):
    write(tmp_path / "repo", "requirements.txt", "nope==9\n")
    plan = D.plan_dependencies(str(tmp_path / "repo"))
    url = "https://bob:hunter2@pkgs.example/simple"
    r = FakeRunner(fail=f"ERROR: No matching distribution found for nope==9 at https://bob:hunter2@pkgs.example/simple")
    with pytest.raises(D.ResolveError) as e:
        D.resolve(plan, r, str(tmp_path / "cache"), index_url=url)
    assert "No matching distribution" in str(e.value) and "hunter2" not in str(e.value) and "bob" not in str(e.value)
    assert os.listdir(tmp_path / "cache") == []


def test_real_pip_resolve_on_none_backend_from_local_index(tmp_path, local_index):
    """End to end without network: pip installs a hash-pinned wheel from a file:// index; phase (b) imports it."""
    url, sha = local_index
    write(tmp_path / "repo", "requirements.txt", f"tinydep==1.0.0 --hash=sha256:{sha}\n")
    plan = D.plan_dependencies(str(tmp_path / "repo"))
    runner = SandboxRunner(backend="none")
    d = D.resolve(plan, runner, str(tmp_path / "cache"), index_url=url)
    assert d.packages == [{"name": "tinydep", "version": "1.0.0", "hash": f"sha256:{sha}"}] and d.plan.mode == "locked-hashes"
    probe = [sys.executable, "-c", "import tinydep; assert tinydep.VALUE == 42"]
    assert runner.run(str(tmp_path / "repo"), probe, deps=d).passed
    assert not runner.run(str(tmp_path / "repo"), probe).passed
    # a wrong hash in the manifest fails the resolve
    write(tmp_path / "repo2", "requirements.txt", f"tinydep==1.0.0 --hash=sha256:{'0' * 64}\n")
    with pytest.raises(D.ResolveError, match="(?i)hash"):
        D.resolve(D.plan_dependencies(str(tmp_path / "repo2")), runner, str(tmp_path / "cache"), index_url=url)


# ------------------------------------------------------------ orchestrator integration

pytest.importorskip("jsonschema")
from aegis.inference.adapters import RecordedPort  # noqa: E402
from aegis.remediate.orchestrator import Budgets, Orchestrator  # noqa: E402

FIX = os.path.join(os.path.dirname(__file__), "fixtures", "remediation")


def _orch(runner, tmp_path, script=(), **kw):
    return Orchestrator(RecordedPort(list(script)), runner, Budgets(patch_attempts=2, test_attempts=2),
                        allow_unsandboxed=True, deps_cache=str(tmp_path / "cache"), **kw)


def test_repo_without_manifest_records_none_and_never_resolves(tmp_path):
    r = FakeRunner()
    rec = _orch(r, tmp_path).run(os.path.join(FIX, "wrapper", "before"), str(tmp_path / "out"))
    assert rec["dependencies"]["status"] == "none" and r.resolves == [] and rec["baseline_tests_pass"]


def test_failed_resolve_holds_every_item_with_reason(tmp_path):
    src = tmp_path / "src"
    shutil.copytree(os.path.join(FIX, "wrapper", "before"), src)
    write(src, "requirements.txt", "cryptography\n")
    r = FakeRunner(fail="ERROR: Could not find a version that satisfies the requirement cryptography")
    rec = _orch(r, tmp_path).run(str(src), str(tmp_path / "out"))
    assert rec["dependencies"]["status"] == "failed"
    (it,) = rec["items"]
    assert it["verdict"].startswith("HOLD - dependency resolution failed: ERROR: Could not find a version")
    assert r.runs == [] and not rec["baseline_tests_pass"]


def test_unsafe_manifest_holds_without_network(tmp_path):
    src = tmp_path / "src"
    shutil.copytree(os.path.join(FIX, "wrapper", "before"), src)
    write(src, "requirements.txt", "--extra-index-url https://evil.example/simple\ncryptography\n")
    r = FakeRunner()
    rec = _orch(r, tmp_path).run(str(src), str(tmp_path / "out"))
    assert r.resolves == [] and rec["items"][0]["verdict"].startswith("HOLD - dependency manifest not resolvable")


def test_unisolated_resolve_refused_by_default(tmp_path):
    src = tmp_path / "src"
    shutil.copytree(os.path.join(FIX, "wrapper", "before"), src)
    write(src, "requirements.txt", "cryptography\n")
    r = FakeRunner()
    o = Orchestrator(RecordedPort([]), r, deps_cache=str(tmp_path / "cache"))
    with pytest.raises(PermissionError, match="dependency resolution"):
        o.run(str(src), str(tmp_path / "out"))
    assert r.resolves == []


def test_resolve_once_from_pristine_tree_and_bound_into_signed_subject(tmp_path, aegis_home):
    """A patch that edits requirements.txt never triggers another (networked) resolve; every test run gets the
    same read-only deps; the resolved-set hash is bound into the signed bundle subject and run record."""
    from test_remediate import WRAPPER_STRONG, make_diff, make_test_proposal, proposal
    from aegis.remediate.workitems import plan_work_items
    from aegis.scanner import scan_path
    src = tmp_path / "src"
    shutil.copytree(os.path.join(FIX, "wrapper", "before"), src)
    write(src, "requirements.txt", "cryptography\n")
    (w,) = plan_work_items(scan_path(str(src)))
    after = tmp_path / "after"
    shutil.copytree(os.path.join(FIX, "wrapper", "after"), after)
    write(after, "requirements.txt", "cryptography\npqcrypto==1.0.0\n")
    diff, touches = make_diff(str(src), str(after))
    assert "requirements.txt" in touches
    r = FakeRunner()
    o = _orch(r, tmp_path, [proposal(w.id, diff, touches, ["pqcrypto"]), make_test_proposal(w.id, WRAPPER_STRONG)])
    rec = o.run(str(src), str(tmp_path / "out"))
    (it,) = rec["items"]
    assert it["verdict"] == "SHIP", it["transitions"]
    assert "pqcrypto" in (tmp_path / "out" / "tree" / "requirements.txt").read_text()
    assert len(r.resolves) == 1 and len(r.runs) > 3 and all(d is o.deps for d in r.runs)
    dep = rec["dependencies"]
    assert dep["status"] == "resolved" and dep["sources"] == ["requirements.txt"] and dep["mode"] == "unpinned-resolved"
    subj = it["bundle"]["subject"]["dependencies"]
    assert subj == {"mode": "unpinned-resolved", "manifest_sha3": dep["manifest_sha3"],
                    "resolved_sha3": dep["resolved_sha3"], "package_count": 1}
    from aegis.signing import verify_bundle
    assert verify_bundle(it["bundle"], [aegis_home["bundle"]])[0]
    att = json.loads((tmp_path / "out" / "tree" / ".aegis" / "attestations" / f"{w.id}.json").read_text())
    assert att["dependencies"]["resolved_sha3"] == dep["resolved_sha3"]
    # second run: cache hit, still one resolve in total
    rec2 = _orch(r, tmp_path, []).run(str(src), str(tmp_path / "out2"))
    assert rec2["dependencies"]["cached"] and len(r.resolves) == 1


# ------------------------------------------------------------ Docker: real network on/off

@needs_docker
def test_docker_resolve_has_network_and_test_phase_does_not(tmp_path):
    write(tmp_path / "repo", "requirements.txt", "six==1.16.0\n")
    plan = D.plan_dependencies(str(tmp_path / "repo"))
    runner = SandboxRunner()
    d = D.resolve(plan, runner, str(tmp_path / "cache"))
    assert [p["name"] for p in d.packages] == ["six"] and d.image_id.startswith("sha256:")
    assert runner.run(str(tmp_path / "repo"), ["python", "-c", "import six"], deps=d).passed
    code = ("import socket,sys\ntry:\n socket.create_connection(('1.1.1.1',53),timeout=3)\n sys.exit(0)\n"
            "except OSError:\n sys.exit(7)\n")
    r = runner.run(str(tmp_path / "repo"), ["python", "-c", code], deps=d)
    assert r.isolated and r.returncode == 7
    w = runner.run(str(tmp_path / "repo"), ["python", "-c", "open('/deps/site/x','w')"], deps=d)
    assert not w.passed  # cache is read-only in the test phase


# ------------------------------------------------------------ threat-model hardening

@pytest.mark.parametrize("field,value,expect", [
    ("name", '"evil\\n--extra-index-url https://x"', "invalid package name"),
    ("version", '"1.0 --index-url=https://x"', "invalid version"),
    ("marker", '"python_version > \'3\' --extra-index-url https://x"', "invalid environment marker"),
    ("hash", '"sha256:zz"', "invalid hash"),
])
def test_lock_fields_cannot_inject_pip_options(tmp_path, field, value, expect):
    h = f'"sha256:{"1" * 64}"'
    name, version, marker = '"attrs"', '"24.2.0"', None
    if field == "name":
        name = value
    elif field == "version":
        version = value
    elif field == "marker":
        marker = value
    else:
        h = value
    dep = f'{{ name = "attrs", marker = {marker} }}' if marker else '{ name = "attrs" }'
    write(tmp_path, "uv.lock", f"""
[[package]]
name = "app"
version = "0.1.0"
source = {{ editable = "." }}
dependencies = [{dep}]
[[package]]
name = {name}
version = {version}
source = {{ registry = "https://pypi.org/simple" }}
wheels = [{{ url = "https://x/a.whl", hash = {h} }}]
""")
    with pytest.raises(D.ManifestError, match=expect):
        D.plan_dependencies(str(tmp_path))


def test_pyproject_requirement_cannot_carry_options(tmp_path):
    write(tmp_path, "pyproject.toml", '[project]\nname = "x"\ndependencies = ["six ; python_version > \'3\' --index-url https://x"]\n')
    with pytest.raises(D.ManifestError, match="carries options"):
        D.plan_dependencies(str(tmp_path))


@pytest.mark.skipif(not hasattr(os, "symlink"), reason="no symlinks")
def test_symlinked_manifest_refused(tmp_path):
    secret = tmp_path / "host-secret.txt"
    secret.write_text("AKIAEXAMPLEKEY\n")
    (tmp_path / "repo").mkdir()
    os.symlink(secret, tmp_path / "repo" / "requirements.txt")
    with pytest.raises(D.ManifestError, match="symlink"):
        D.plan_dependencies(str(tmp_path / "repo"))


def test_require_locked_holds_unpinned_repo(tmp_path):
    src = tmp_path / "src"
    shutil.copytree(os.path.join(FIX, "wrapper", "before"), src)
    write(src, "requirements.txt", "cryptography\n")
    r = FakeRunner()
    rec = _orch(r, tmp_path, require_locked=True).run(str(src), str(tmp_path / "out"))
    assert r.resolves == [] and "requires hash-locked" in rec["items"][0]["verdict"]


def test_hashed_requirements_missing_a_transitive_dep_fail_the_resolve(tmp_path):
    root = tmp_path / "index"
    fname, sha = make_wheel(str(root / "files"), requires=("otherdep",))
    write(root, "simple/tinydep/index.html", f'<a href="../../files/{fname}#sha256={sha}">{fname}</a>')
    write(root, "simple/otherdep/index.html", "")
    write(tmp_path / "repo", "requirements.txt", f"tinydep==1.0.0 --hash=sha256:{sha}\n")
    with pytest.raises(D.ResolveError):
        D.resolve(D.plan_dependencies(str(tmp_path / "repo")), SandboxRunner(backend="none"), str(tmp_path / "cache"),
                  index_url=(root / "simple").as_uri())


@pytest.mark.parametrize("exc", [FileNotFoundError("docker"), __import__("subprocess").TimeoutExpired("docker pull", 600)])
def test_docker_infrastructure_errors_hold_instead_of_crashing(tmp_path, monkeypatch, exc):
    import aegis.sandbox as sbx

    def boom(*a, **k):
        raise exc
    import subprocess
    import types
    monkeypatch.setattr(sbx, "subprocess", types.SimpleNamespace(run=boom, TimeoutExpired=subprocess.TimeoutExpired))
    src = tmp_path / "src"
    shutil.copytree(os.path.join(FIX, "wrapper", "before"), src)
    write(src, "requirements.txt", "cryptography\n")
    rec = Orchestrator(RecordedPort([]), SandboxRunner(), deps_cache=str(tmp_path / "cache")).run(str(src), str(tmp_path / "out"))
    assert rec["dependencies"]["status"] == "failed"
    assert rec["items"][0]["verdict"].startswith("HOLD - dependency resolution failed: sandbox image")
