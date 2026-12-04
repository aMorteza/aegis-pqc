#!/usr/bin/env python3
"""Changelog fragments: each pull request adds its own file under changes/ instead of editing CHANGELOG.md, so
parallel pull requests never touch the same lines. See changes/README.md.

  python tools/changelog.py check                  validate every fragment's name and content
  python tools/changelog.py preview                print the next release's notes (Unreleased + fragments)
  python tools/changelog.py release X.Y.Z [DATE]   write them under "## [X.Y.Z] - DATE" and delete the fragments
"""
import datetime
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SECTIONS = ["Added", "Changed", "Deprecated", "Removed", "Fixed", "Security"]
KINDS = {s.lower(): s for s in SECTIONS}
NAME = re.compile(r"^[a-z0-9][a-z0-9-]*\.(" + "|".join(KINDS) + r")\.md$")


def fragments(changes_dir):
    """[(path, section, text)], sorted by file name; raises ValueError on a malformed fragment."""
    out = []
    if not os.path.isdir(changes_dir):
        return out
    for fn in sorted(os.listdir(changes_dir)):
        if fn == "README.md" or fn.startswith("."):
            continue
        p = os.path.join(changes_dir, fn)
        m = NAME.match(fn)
        if not m:
            raise ValueError(f"{fn}: name must be <short-name>.<{'|'.join(KINDS)}>.md (lower case, hyphens)")
        text = open(p, encoding="utf-8").read().strip()
        if not text.startswith("- "):
            raise ValueError(f"{fn}: must contain one or more Markdown bullets starting with '- '")
        if re.search(r"^#", text, re.M):
            raise ValueError(f"{fn}: no headings; the file name picks the section")
        out.append((p, KINDS[m.group(1)], text))
    return out


def _split(changelog):
    """(head up to and including the Unreleased heading, Unreleased body, rest from the next release heading)."""
    m = re.search(r"^## \[Unreleased\][^\n]*\n", changelog, re.M)
    if not m:
        raise ValueError("CHANGELOG.md has no '## [Unreleased]' heading")
    n = re.search(r"^## \[", changelog[m.end():], re.M)
    end = m.end() + n.start() if n else len(changelog)
    return changelog[:m.end()], changelog[m.end():end], changelog[end:]


def _sections(body):
    """Parse '### Section' blocks of an Unreleased body into {section: [text, ...]}; keeps any preamble."""
    found, cur, pre = {}, None, []
    for line in body.splitlines():
        h = re.match(r"^### (\w+)\s*$", line)
        if h:
            cur = h.group(1)
            found.setdefault(cur, [])
            continue
        (found[cur] if cur else pre).append(line)
    blocks = {k: "\n".join(v).strip() for k, v in found.items()}
    return "\n".join(pre).strip(), {k: v for k, v in blocks.items() if v}


def notes(body, frags):
    pre, blocks = _sections(body)
    for _, sec, text in frags:
        blocks[sec] = (blocks[sec] + "\n" + text) if blocks.get(sec) else text
    order = SECTIONS + sorted(k for k in blocks if k not in SECTIONS)
    parts = [pre] if pre else []
    parts += [f"### {k}\n{blocks[k]}" for k in order if blocks.get(k)]
    return "\n\n".join(parts)


def main(argv):
    if not argv or argv[0] not in ("check", "preview", "release"):
        print(__doc__.strip()); return 2
    changes = os.path.join(ROOT, "changes")
    path = os.path.join(ROOT, "CHANGELOG.md")
    try:
        frags = fragments(changes)
        if argv[0] == "check":
            print(f"{len(frags)} fragment(s) OK"); return 0
        head, body, rest = _split(open(path, encoding="utf-8").read())
        text = notes(body, frags)
        if argv[0] == "preview":
            print(text); return 0
        if len(argv) < 2 or not re.match(r"^\d+\.\d+\.\d+$", argv[1]):
            print("usage: release X.Y.Z [YYYY-MM-DD]"); return 2
        date = argv[2] if len(argv) > 2 else datetime.date.today().isoformat()
        if not text:
            print("nothing to release: Unreleased is empty and there are no fragments"); return 1
        with open(path, "w", encoding="utf-8") as f:
            f.write(f"{head}\n## [{argv[1]}] - {date}\n\n{text}\n\n{rest}")
        for p, _, _ in frags:
            os.remove(p)
        print(f"CHANGELOG.md: {argv[1]} written from Unreleased and {len(frags)} fragment(s)"); return 0
    except ValueError as e:
        print(f"changelog: {e}"); return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
