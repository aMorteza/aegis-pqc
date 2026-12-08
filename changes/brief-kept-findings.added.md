- The patch brief names the findings a human kept out of a work item. When `.aegis/suppressions.json` (or the baseline)
  takes some findings of an item's own rules out of its files, the request now lists the item's findings and the kept
  ones with their reasons, and tells the model to leave the kept paths classical and untouched rather than decline the
  whole item. Items with nothing kept out send byte-identical prompts.
