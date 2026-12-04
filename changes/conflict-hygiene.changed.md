- Pull requests add a changelog fragment under `changes/` instead of editing `CHANGELOG.md`;
  `tools/changelog.py release X.Y.Z` assembles them at release (see changes/README.md). Subcommands are one line each
  in `aegis.cli.COMMANDS` (alphabetical; `"module:function"` entries are imported on first use). Core dependencies
  are listed alphabetically, one per line.
