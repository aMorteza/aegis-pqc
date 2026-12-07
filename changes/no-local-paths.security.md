- Signed evidence no longer records the local directory a scan ran in. The inventory's `root` is now `"."` and
  explicit `--suppressions` / `--baseline` files are named relative to the scanned tree (or by file name when
  outside it), so bundles no longer leak usernames or internal folder names through `inventory_hash`. Not a format
  change: older bundles that carry an absolute path still verify unchanged.
