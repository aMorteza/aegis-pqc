"""Turn a scan inventory into migration work items.

A work item is one migration unit: the findings of one supported policy in one
directory of one language. Each policy names the task, the seed examples taken
from the proven pattern families, and the dependencies a patch may add."""
from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass

from ..go_template import HYBRID_GO
from ..hybrid_template import HYBRID_SIGNER
from ..kex_template import HYBRID_KEX
from ..rs_template import HYBRID_RS

# Approved dependencies per ecosystem (spec §11 decision 3, tiers 1 and 2).
ALLOWED_DEPS = {
    "Python": ("pqcrypto", "cryptography"),
    "Go": ("github.com/cloudflare/circl",),
    "Rust": ("ml-dsa", "ml-kem", "sha2", "sha3", "aws-lc-rs"),
}


@dataclass(frozen=True)
class Policy:
    id: str
    rule: str
    task: str
    examples: dict  # language -> (example path, example source)


POLICIES = (
    Policy("ED25519 -> HYBRID-ED25519-MLDSA65", "ED25519",
           "Migrate Ed25519 signing and verification to hybrid Ed25519 + ML-DSA-65 (FIPS 204): sign with both, "
           "accept only if both verify, preserve the public API, and persist the ML-DSA-65 key the same way the "
           "Ed25519 key is persisted.",
           {"Python": ("example/hybrid_signer.py", HYBRID_SIGNER), "Go": ("example/hybrid.go", HYBRID_GO),
            "Rust": ("example/hybrid.rs", HYBRID_RS)}),
    Policy("X25519 -> HYBRID-X25519-MLKEM768", "ECDH_X25519",
           "Migrate X25519 key agreement to hybrid X25519 + ML-KEM-768 (FIPS 203): both secrets feed one combiner "
           "that also binds the ciphertext and recipient key; remove the classical-only path; preserve the public "
           "API; persist the ML-KEM-768 key the same way the X25519 key is persisted.",
           {"Python": ("example/hybrid_kex.py", HYBRID_KEX)}),
)


@dataclass(frozen=True)
class WorkItem:
    id: str
    policy: Policy
    language: str
    directory: str
    files: tuple[str, ...]

    @property
    def allowed_paths(self) -> tuple[str, ...]:
        return (self.directory + "/",) if self.directory else ("",)


def plan_work_items(inventory: dict) -> list[WorkItem]:
    groups: dict[tuple, set] = {}
    by_rule = {p.rule: p for p in POLICIES}
    for f in inventory["findings"]:
        pol = by_rule.get(f["rule"])
        if not pol or f["language"] not in pol.examples or _is_test(f["file"]):
            continue
        key = (pol.id, f["language"], os.path.dirname(f["file"]))
        groups.setdefault(key, set()).add(f["file"])
    items = []
    for (pid, lang, d), files in sorted(groups.items()):
        pol = next(p for p in POLICIES if p.id == pid)
        digest = hashlib.sha3_256(f"{pid}|{lang}|{d}".encode()).hexdigest()[:8]
        items.append(WorkItem(f"wi-{digest}", pol, lang, d, tuple(sorted(files))))
    return items


def _is_test(path: str) -> bool:
    parts = path.replace("\\", "/").split("/")
    name = parts[-1]
    return ("tests" in parts[:-1] or "test" in parts[:-1] or name.startswith("test_")
            or name.endswith(("_test.py", "_test.go")))


is_test_path = _is_test
