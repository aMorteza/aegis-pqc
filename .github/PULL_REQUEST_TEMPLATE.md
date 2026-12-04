## What and why

## How I verified it
- [ ] `python -m pytest -q` passes
- [ ] User-visible change: a fragment in `changes/` (not an edit to `CHANGELOG.md`; see changes/README.md)
- [ ] Trust-model changes include a negative test in `tests/test_trust.py`
- [ ] New migration patterns kill 100% of mutants on their reference example

## Notes for reviewers
