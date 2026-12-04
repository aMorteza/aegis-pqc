# Changelog fragments

Don't edit `CHANGELOG.md` in a pull request. Add a file here instead, so parallel pull requests never edit the
same lines:

```
changes/<short-name>.<added|changed|deprecated|removed|fixed|security>.md
```

- `<short-name>`: lower case and hyphens, unique to your change (the branch name works), e.g. `mcp-server.added.md`.
- Content: one or more Markdown bullets in the CHANGELOG's style, no headings. Use two files for two sections.
- Check: `python tools/changelog.py check`. Preview the next release's notes: `python tools/changelog.py preview`.

At release, `python tools/changelog.py release X.Y.Z` moves the `## [Unreleased]` notes and every fragment under
`## [X.Y.Z] - <date>` and deletes the fragments (see docs/RELEASING.md).
