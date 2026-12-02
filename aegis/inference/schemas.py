"""JSON Schemas for every InferencePort operation (the port contract).

Schemas stay within the subset that provider structured-output modes accept
(type, properties, required, items, enum, additionalProperties: false, every
property required). Extra constraints are checked client-side in `check_extra`.
"""
from __future__ import annotations

_STR = {"type": "string"}
_STRS = {"type": "array", "items": _STR}
_DEP = {"type": "object", "additionalProperties": False, "required": ["ecosystem", "name", "version"],
        "properties": {"ecosystem": {"type": "string", "enum": ["pypi", "go", "crates", "npm", "maven"]},
                       "name": _STR, "version": _STR}}

PATCH_PROPOSAL = {
    "type": "object", "additionalProperties": False,
    "required": ["work_item", "diff", "touches", "new_dependencies", "key_material_changes", "api_preserved", "rationale"],
    "properties": {
        "work_item": _STR,
        "diff": _STR,
        "touches": _STRS,
        "new_dependencies": {"type": "array", "items": _DEP},
        "key_material_changes": {"type": "array", "items": {
            "type": "object", "additionalProperties": False, "required": ["kind", "algorithm", "persisted_via"],
            "properties": {"kind": {"type": "string", "enum": ["new-keypair", "derived-seed", "loaded-existing"]},
                           "algorithm": _STR, "persisted_via": _STR}}},
        "api_preserved": {"type": "boolean"},
        "rationale": _STR,
    },
}

TEST_PROPOSAL = {
    "type": "object", "additionalProperties": False,
    "required": ["work_item", "files", "covers", "rationale"],
    "properties": {
        "work_item": _STR,
        "files": {"type": "array", "items": {
            "type": "object", "additionalProperties": False, "required": ["path", "content"],
            "properties": {"path": _STR, "content": _STR}}},
        "covers": {"type": "object", "additionalProperties": False,
                   "required": ["equivalence", "tamper_rejection", "classical_rejection"],
                   "properties": {"equivalence": {"type": "boolean"}, "tamper_rejection": {"type": "boolean"},
                                  "classical_rejection": {"type": "boolean"}}},
        "rationale": _STR,
    },
}

PR_DESCRIPTION = {
    "type": "object", "additionalProperties": False,
    "required": ["title", "summary", "risk_notes", "touched_files", "new_dependencies"],
    "properties": {"title": _STR, "summary": _STR, "risk_notes": _STRS, "touched_files": _STRS,
                   "new_dependencies": {"type": "array", "items": _DEP}},
}

SCHEMAS = {"propose_patch": ("aegis.patch_proposal.v1", PATCH_PROPOSAL),
           "propose_tests": ("aegis.test_proposal.v1", TEST_PROPOSAL),
           "describe_change": ("aegis.pr_description.v1", PR_DESCRIPTION)}


def validate(op: str, obj) -> list[str]:
    """Return a list of validation errors (empty = valid)."""
    from jsonschema import Draft202012Validator
    _, schema = SCHEMAS[op]
    errs = [f"{'/'.join(map(str, e.path)) or '<root>'}: {e.message}" for e in Draft202012Validator(schema).iter_errors(obj)]
    return errs or check_extra(op, obj)


def check_extra(op: str, obj) -> list[str]:
    errs = []
    if op == "propose_patch":
        if len(obj["diff"]) > 200_000: errs.append("diff: exceeds 200000 characters")
        if not obj["diff"].lstrip().startswith(("---", "diff ")): errs.append("diff: not a unified diff")
        if len(obj["rationale"]) > 2000: errs.append("rationale: exceeds 2000 characters")
    if op == "propose_tests":
        if not obj["files"]: errs.append("files: at least one test file required")
        for f in obj["files"]:
            p = f["path"]
            if p.startswith("/") or ".." in p.split("/"): errs.append(f"files: unsafe path {p!r}")
    if op == "describe_change" and len(obj["title"]) > 120: errs.append("title: exceeds 120 characters")
    return errs
