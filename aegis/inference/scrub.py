"""Secret scrubbing for context sent to a model (spec §11 decision 2).
Replaces likely credentials with stable placeholders before hashing or sending.

`extended=True` (the agent loop's explorer and loop messages only) adds unquoted secret assignments and URL
credentials, and keeps a redacted private-key block's line count so later line numbers stay true. The default is
unchanged: single-shot prompts, and therefore their hashes, are byte-identical to before."""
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
# Extended only. `scheme://user:pass@` keeps the user, redacts the password. Bounded quantifiers (scheme, key
# prefix and suffix) and an unambiguous snake_case lookahead (split at its first `_`) keep both extended patterns
# linear on crafted single-line input.
_URL_CREDENTIAL = re.compile(r"(?i)\b([a-z][a-z0-9+.\-]{0,32}://[^\s/:@'\"]+:)([^\s/@'\"]+)(@)")
# Extended only. Line-anchored `KEY=VALUE` / `KEY: VALUE` (env, ini, yaml) whose key names a secret. The value is
# one bare token: no quotes, brackets, parentheses, commas or whitespace (so code like `api_key = get_key()` or
# `token = os.environ["T"]` is left alone), not a dotted name (`self.token`), not a letters-only or snake_case
# name (`self._secret = cookie_secret`), not a CamelCase type name that ends in a capitalised word
# (`room_auth_sk: Ed25519PrivateKey`: an annotation, which the agent must see to patch the code around it; a value
# ending in digits, like `SuperSecret2024`, is still redacted), not a URL, at least 8 characters. The type-name
# lookahead is unambiguous (each word starts at an uppercase letter), so it stays linear.
_BARE_ASSIGNMENT = re.compile(
    r"(?im)^([ \t]*(?:export[ \t]+)?[\w.-]{0,64}?"
    r"(?:password|passwd|secret|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|credentials?|auth)"
    r"(?:[_.-][\w.-]{0,64})?[ \t]*[:=][ \t]*)"
    r"(?![A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+[ \t\r]*$)(?![A-Za-z_]+[ \t\r]*$)(?![a-z_][a-z0-9]*_[a-z0-9_]*[ \t\r]*$)"
    r"(?!(?-i:[A-Z][a-z]*(?:[0-9]*[A-Z][a-z]+)+)[ \t\r]*$)"  # case-sensitive inside the (?i) pattern
    r"(?!\S*://)"
    r"([^\s'\"()\[\]{}<>,;]{8,})([ \t\r]*)$")  # \r: CRLF files


def _tag(kind: str, value: str) -> str:
    return f"<REDACTED:{kind}:{hashlib.sha3_256(value.encode()).hexdigest()[:8]}>"


def scrub(text: str, extended: bool = False) -> tuple[str, int]:
    """Return (scrubbed_text, number_of_replacements)."""
    count = 0

    for kind, rx in _PATTERNS:
        if kind == "assigned-secret":
            def rep(m, kind=kind):
                nonlocal count; count += 1
                return f"{m.group(1)}{m.group(2)}{_tag(kind, m.group(3))}{m.group(2)}"
        elif kind == "private-key" and extended:
            def rep(m, kind=kind):
                nonlocal count; count += 1
                return _tag(kind, m.group(0)) + "\n" * m.group(0).count("\n")
        else:
            def rep(m, kind=kind):
                nonlocal count; count += 1
                return _tag(kind, m.group(0))
        text = rx.sub(rep, text)
    if extended:
        def url_rep(m):
            nonlocal count; count += 1
            return f"{m.group(1)}{_tag('url-credential', m.group(2))}{m.group(3)}"

        def bare_rep(m):
            nonlocal count; count += 1
            return f"{m.group(1)}{_tag('assigned-secret', m.group(2))}{m.group(3)}"
        text = _URL_CREDENTIAL.sub(url_rep, text)
        text = _BARE_ASSIGNMENT.sub(bare_rep, text)
    return text, count
