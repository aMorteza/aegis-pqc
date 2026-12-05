"""Builds the e2e fixture fleet at test time (tests/test_fleet_e2e.py): four local bare git repositories, the manifest,
and one answer book per Python service.

  token-issuer  signer      signer/ from staged_services/before, a signer-only baseline test, deploy/values.yaml
  orders-api    verifier    verifier/ from staged_services/before, a verifier-only baseline test
  ledger-api    verifier    the same, plus config/trust.py holding the signer's Ed25519 key (what `discover` finds)
  audit-go      verifier    a Go manual node

Answer books are written from `reference_script("staged_services")` at test time rather than committed: the book is
bound to the exact prompts (a committed copy would go stale), and AnswerBookPort writes request files into its
directory on a miss. The fixture's two work items keep their directories (signer/, verifier/), so their ids and
reference diffs carry over to the split repositories unchanged.
"""
import json
import os
import shutil
import string
import subprocess

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

HERE = os.path.dirname(os.path.abspath(__file__))
STAGED = os.path.join(HERE, "..", "remediation", "staged_services")
BEFORE = os.path.join(STAGED, "before")
SIGNER_ED25519 = Ed25519PrivateKey.from_private_bytes(bytes(range(32))).public_key().public_bytes_raw().hex()
PYTHON_SERVICES = {"token-issuer": "signer", "orders-api": "verifier", "ledger-api": "verifier"}
VERIFIERS = ("audit-go", "ledger-api", "orders-api")

_PREAMBLE = 'import os, sys\nsys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))\n'
SIGNER_TEST = _PREAMBLE + '''from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from signer.service import SignerService


def test_signatures_verify_with_the_published_key():
    s = SignerService()
    pk = Ed25519PublicKey.from_public_bytes(s.public_key())
    for m in (b"", b"order:42", bytes(range(256))):
        pk.verify(s.sign(m), m)
'''
VERIFIER_TEST = _PREAMBLE + '''from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from verifier.service import VerifierService


def test_accepts_the_signer_and_rejects_edits():
    sk = Ed25519PrivateKey.generate()
    v = VerifierService(sk.public_key().public_bytes_raw())
    sig = sk.sign(b"order:42")
    assert v.verify(b"order:42", sig)
    assert not v.verify(b"order:43", sig)
    assert not v.verify(b"order:42", Ed25519PrivateKey.generate().sign(b"order:42"))
'''
GO_MAIN = '''package main

import (
\t"crypto/ed25519"
\t"fmt"
\t"os"
)

// Verifies token-issuer signatures. Its public key arrives through TOKEN_ISSUER_KEY at deploy time.
func verify(pub ed25519.PublicKey, msg, sig []byte) bool {
\treturn ed25519.Verify(pub, msg, sig)
}

func main() {
\tfmt.Println(verify(ed25519.PublicKey(os.Getenv("TOKEN_ISSUER_KEY")), []byte("order:42"), nil))
}
'''


def _git(*args, cwd):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout


def _repo(root, name, files, copy=()):
    """A bare repository `<root>/<name>.git` whose main branch holds `files` ({rel: text}) and the `copy` dirs of
    staged_services/before."""
    seed = os.path.join(root, f"seed-{name}")
    for d in copy:
        shutil.copytree(os.path.join(BEFORE, d), os.path.join(seed, d), ignore=shutil.ignore_patterns("__pycache__"))
    for rel, text in files.items():
        os.makedirs(os.path.dirname(os.path.join(seed, rel)), exist_ok=True)
        with open(os.path.join(seed, rel), "w", encoding="utf-8") as f:
            f.write(text)
    bare = os.path.join(root, f"{name}.git")
    _git("init", "--quiet", "--bare", "-b", "main", bare, cwd=root)
    _git("init", "--quiet", "-b", "main", cwd=seed)
    _git("add", "-A", cwd=seed)
    _git("commit", "--quiet", "-m", f"{name}: initial", cwd=seed)
    _git("push", "--quiet", bare, "main", cwd=seed)
    return bare


def build_repos(root):
    """{service id: bare repository path}."""
    os.makedirs(root, exist_ok=True)
    return {
        "token-issuer": _repo(root, "token-issuer", {
            "tests/test_signer.py": SIGNER_TEST,
            "deploy/values.yaml": "env:\n  AEGIS_PQC_SIGNATURE_MODE: classical\n"}, copy=("signer",)),
        "orders-api": _repo(root, "orders-api", {"tests/test_verifier.py": VERIFIER_TEST}, copy=("verifier",)),
        "ledger-api": _repo(root, "ledger-api", {
            "tests/test_verifier.py": VERIFIER_TEST,
            "config/trust.py": f'# Ed25519 key of the token issuer\nTOKEN_ISSUER_KEY = "{SIGNER_ED25519}"\n'},
            copy=("verifier",)),
        "audit-go": _repo(root, "audit-go", {"go.mod": "module example.com/audit\n\ngo 1.22\n", "main.go": GO_MAIN}),
    }


def write_manifest(path, repos, writer, operator):
    with open(os.path.join(HERE, "aegis-fleet.toml"), encoding="utf-8") as f:
        template = string.Template(f.read())
    with open(path, "w", encoding="utf-8") as f:
        f.write(template.substitute(token_issuer=repos["token-issuer"], orders_api=repos["orders-api"],
                                    ledger_api=repos["ledger-api"], audit_go=repos["audit-go"],
                                    signer_ed25519=SIGNER_ED25519, writer=writer, operator=operator))


def write_answer_books(root):
    """`<root>/<service>/NN-<op>.json` for each Python service: the reference model's answers for the one
    staged_services work item in that service's directory (patch, tests, PR description)."""
    from _qualify_helpers import reference_script, reference_tests
    script = reference_script("staged_services")
    plan = reference_tests("staged_services")
    per_item = len(script) // len(plan)
    assert per_item == 3, per_item
    by_dir = {w.directory: script[i * per_item:(i + 1) * per_item] for i, (w, _, _) in enumerate(plan)}
    for w, _, _ in plan:
        assert all(a.get("work_item") in (None, w.id) for a in by_dir[w.directory]), w.directory
    ops = ("propose_patch", "propose_tests", "describe_change")
    for sid, directory in PYTHON_SERVICES.items():
        d = os.path.join(root, sid)
        os.makedirs(d)
        for i, (op, answer) in enumerate(zip(ops, by_dir[directory]), 1):
            with open(os.path.join(d, f"{i:02d}-{op}.json"), "w", encoding="utf-8") as f:
                json.dump(answer, f)
    return root


def merge(forge, url):
    """Merge a FakeForge pull request: mark it merged and fast-forward the base branch of its bare repository to the
    pull request branch, as a real merge would (later config pull requests are computed against the base)."""
    with open(os.path.join(forge.root, "prs.json"), encoding="utf-8") as f:
        (pr,) = [p for p in json.load(f) if p["url"] == url]
    repo, branch, base = pr["repo"], pr["branch"], pr["base"]
    old = _git("rev-parse", f"refs/heads/{base}", cwd=repo).strip()
    subprocess.run(["git", "merge-base", "--is-ancestor", old, f"refs/heads/{branch}"], cwd=repo, check=True)
    _git("update-ref", f"refs/heads/{base}", f"refs/heads/{branch}", old, cwd=repo)
    forge.merge(url)
