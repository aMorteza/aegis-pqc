"""Secret scrubbing for context sent to a model (spec §11 decision 2).
Replaces likely credentials with stable placeholders before hashing or sending."""
from __future__ import annotations

import hashlib
import re

_PATTERNS = [
    ("private-key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL)),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("anthropic-key", re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}")),
    ("openai-key", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9]{20,}")),
    ("github-token", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,})")),
    ("slack-token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
    ("assigned-secret", re.compile(
        r"(?i)((?:api[_-]?key|secret|password|passwd|token|access[_-]?key)\s*[:=]\s*)(['\"])([^'\"\n]{8,})\2")),
]


def scrub(text: str) -> tuple[str, int]:
    """Return (scrubbed_text, number_of_replacements)."""
    count = 0

    def tag(kind, value):
        return f"<REDACTED:{kind}:{hashlib.sha3_256(value.encode()).hexdigest()[:8]}>"

    for kind, rx in _PATTERNS:
        if kind == "assigned-secret":
            def rep(m, kind=kind):
                nonlocal count; count += 1
                return f"{m.group(1)}{m.group(2)}{tag(kind, m.group(3))}{m.group(2)}"
        else:
            def rep(m, kind=kind):
                nonlocal count; count += 1
                return tag(kind, m.group(0))
        text = rx.sub(rep, text)
    return text, count
