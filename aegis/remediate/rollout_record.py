"""Signed rollout record (bundle format 1.3) and the PR section generated from it."""
from .. import rollout_helper
from ..data import aegis_pqc_rollout
from ..data.aegis_pqc_rollout import DEFAULT, MODES, SETTING

NOTICE = ("Staged rollout: a SHIP at the default mode (accept-both) means no PQC protection until signers move "
          "to sign-hybrid.")

_STEPS = [
    "Deploy this change to every signer and verifier (default accept-both: no behaviour change for classical).",
    "Publish each signer's ML-DSA-65 public key (pqc_public_key_bytes()) to every verifier of its signatures, via AEGIS_PQC_PEER_KEYS or the constructor argument.",
    "When every verifier runs accept-both and holds the key: set sign-hybrid on signers.",
    "When no classical signature still in circulation can be valid (longest token/signature lifetime has passed): set hybrid-only everywhere.",
    "Later: run the cleanup patch to remove the classical paths (phase 2).",
]
KNOWN_LIMIT = ("Known limit: the shape check does not see a slot-passed public method called directly from outside "
               "the module; review direct calls to PQC sign/verify wrappers.")
_RISKS = [
    "Signature size grows from 64 B to about 3.4 KB; check header, cookie and message size limits before sign-hybrid.",
    "In classical, accept-both and sign-hybrid, a classical-only signature is accepted (downgrade window).",
]


def record(strategy: str, helper_rel: str | None) -> dict:
    if strategy != "staged":
        return {"strategy": "cutover"}
    return {"strategy": "staged", "setting": SETTING, "modes": list(MODES),
            "default": DEFAULT, "protection_at_default": "none",
            "helper": {"file": helper_rel, "version": aegis_pqc_rollout.HELPER_VERSION, "sha3": rollout_helper.SHA3},
            "steps": list(_STEPS), "risks": list(_RISKS)}


def pr_section(rec: dict) -> str:
    if rec.get("strategy") != "staged":
        return "## Rollout\n\nRollout: cutover (hard switch)\n"
    out = ["## Rollout", "",
           f"Staged rollout, controlled by `{rec['setting']}` (default `{rec['default']}`; "
           f"protection at the default: **{rec['protection_at_default']}**).", "",
           "| Mode | Meaning |", "|---|---|",
           "| `classical` | classical signatures only |",
           "| `accept-both` | sign classical, accept classical or hybrid (default) |",
           "| `sign-hybrid` | sign hybrid, accept classical or hybrid |",
           "| `hybrid-only` | sign and accept hybrid only |", "", "Steps:", ""]
    out += [f"{i}. {s}" for i, s in enumerate(rec["steps"], 1)]
    out += ["", "Risks:", ""] + [f"- {r}" for r in rec["risks"]]
    h = rec["helper"]
    out += ["", f"Helper: `{h['file']}` (version {h['version']}, sha3 `{h['sha3']}`)", "", KNOWN_LIMIT, ""]
    return "\n".join(out)
