# Real-Repo Readiness Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let `aegis remediate` get past the environment on real external Python repositories, so a gated, signed
SHIP becomes reachable. In a no-model dry run on 13 public repositories (2026-12-05), every item stopped before any
model call.

**Architecture:** Four independent fixes:
1. explain baseline failures;
2. `git` in the Python sandbox image;
3. a dependency planner that handles real manifests;
4. an opt-in gate that tolerates tests already failing before the patch. It is signed into the bundle as format
   1.4, and verifiers reject it unless the relying party opts in.

**Tech Stack:** Python 3.12, pytest, Docker.

**Spec:** this document is the short design; the user approved the four fixes on 2026-12-05.

## Short design

**Intent.** The project's priority is one end-to-end SHIP on a non-trivial external repository. The dry run found
four blockers in Aegis, none of them in the model or the gate itself:

| Candidate | Stopped on |
|---|---|
| agent-link | 5 of 474 tests need `git` |
| meridian, Open-Case, castor | baseline failures with no recorded cause |
| flyto-core | `.[ai]` self-reference in `requirements-integrations.txt` |
| securesystemslib | `-e` in `requirements-dev.txt` |
| apprise | every dependency group installed, including Windows-only `pywin32` |

**Approaches considered**

- **Fix 4: tolerate baseline failures.**
  - (a) Treat any baseline failure as fatal, as today. Most real repositories have a few tests that only pass on a
    developer's machine.
  - (b) Silently ignore baseline failures. That weakens the meaning of SHIP without telling verifiers.
  - (c) **Chosen.** Record the failing test IDs and sign them into the bundle. The gate requires that no other test
    fails, a new bundle format (1.4) makes old verifiers fail closed, and the relying party opts in with
    `--max-baseline-failures N` (default 0).
- **Fix 3: dependency planner.**
  - Loosening the refusals for any local path was rejected.
  - Instead, only the project's own self-reference (`.`, `.[extras]`, `-e .`, `-e .[extras]`) expands into its
    static `pyproject.toml` dependencies. Other local paths are still refused.

**Non-goals:**
- building source-only (sdist) packages;
- Go/Rust known-failure support (Go/Rust stay strict);
- the GitHub Action;
- the live model run.

**Anti-goals:**
- a SHIP whose bundle hides that tests were failing;
- any change in behaviour when the operator passes no new flag. The default `max_baseline_failures=0` keeps every
  run exactly as strict as today; only fixes 1–3 change default behaviour.

## Global Constraints

- **Default behaviour stays strict.**
  - `max_baseline_failures` defaults to 0, and a run with 0 behaves exactly as today, apart from the new recorded
    detail.
  - Bundles from such runs keep format 1.3. Format 1.4 is emitted only when the signed baseline-failure list is
    non-empty.
- **Exact strings:**
  - HOLD reason: `existing tests fail before any change (<k> failing: <id1>, <id2>, <id3>[, …])`, with at most 3 IDs
    and `, …` when there are more. When there are no parsable IDs: `existing tests fail before any change (exit
    <rc>[, timed out])`.
  - When the cap is exceeded: `existing tests fail before any change (<k> failing, more than --max-baseline-failures
    <N>)`.
  - When the baseline passes no test: `existing tests fail before any change (no test passed)`.
- **Run record.** Key `"baseline"` holds `{"returncode", "timed_out", "passed": <int|null>, "failing": [ids, at most
  200, sorted], "failing_total": <int>, "collection_errors": [ids], "output_tail": <last 4000 chars of stdout+stderr,
  scrubbed with the inference scrubber>}`. `baseline_tests_pass` stays.
- **Bundle.** A signed field `"baseline_failures": {"count": k, "tests": [sorted ids], "sha3": sha3(canonical_json(sorted ids))}`
  is present only in format 1.4. The tail and output are never signed and never shipped in the bundle.
- **Verifier.**
  - `tools/aegis-verify.py` accepts format 1.4.
  - The new policy flag `--max-baseline-failures N` defaults to 0. A 1.4 bundle with `count > N` fails the check
    `policy_baseline_failures`; a bundle below 1.4 counts as 0.
  - `aegis verify-bundle` passes the flag through, if it calls the same verifier code.
- **Pytest only.** Python test commands gain `-rfE` (to list failures) and `--continue-on-collection-errors`. Go/Rust
  commands are unchanged; for them known failures are never tolerated.
- **Image.** `git` is installed in `docker/sandbox-python.Dockerfile`. `aegis/data/sandbox-python.Dockerfile` is kept
  identical; a test already enforces the sync.
- **Process:**
  - Never use `~/.aegis`; tests use a temp `AEGIS_HOME`.
  - Never kill processes you didn't start.
  - Commits end with your own system attribution line.
  - Never commit `.superpowers/` files.

## Review Focus

1. **A baseline where a whole test module fails to import** (collection error), as in `frappe/cargo` (no `frappe`
   installed). The module's ID counts toward `failing` and `collection_errors`. If no test passes, HOLD `(no test
   passed)` even with a large cap (Task 1 and Task 4 tests).
2. **A mutant that only breaks a test that was already failing.** It must survive, not count as killed. A mutant that
   breaks any other test is killed (Task 4).
3. **A differential test that "fails" on the unpatched tree only because of a known failure.** The new test itself
   must fail there, judged by its own node IDs (Task 4).
4. **A 1.4 bundle checked by today's verifier, and by the new verifier without the flag.** Both reject it (Task 4).
5. **A requirements file listing `-e .[test]` plus a real package.** The self-reference expands to the project's
   static deps plus its `test` extra; a `-e ../other` path is still refused (Task 3).

---

### Task 1: Explain baseline failures (pytest outcome parser + run record)

**Files:**
- Create: `aegis/remediate/test_outcome.py`
- Modify: `aegis/remediate/orchestrator.py` (`test_command` lines 105–117; baseline block 254–270)
- Test: `tests/test_test_outcome.py`, `tests/test_remediate_baseline.py` (create, or add to the existing orchestrator
  tests if a better home exists: `grep -ln "existing tests fail" tests`)

**Interfaces:**
- **Produces:**

  ```python
  @dataclass(frozen=True)
  class TestOutcome:
      returncode: int; timed_out: bool
      passed: int | None                 # from the pytest summary line; None if absent
      failing: frozenset[str]            # FAILED/ERROR node ids (collection errors included)
      collection_errors: frozenset[str]  # ERROR ids that are files/modules (no "::")
      def summary(self) -> str           # the HOLD-reason parenthetical defined in Global Constraints
  def parse(result: SandboxResult, is_pytest: bool) -> TestOutcome
  def baseline_record(outcome: TestOutcome, result: SandboxResult) -> dict   # the "baseline" run-record value
  ```

- **Parsing:**
  - Lines matching `^(FAILED|ERROR) (\S+)( - .*)?$` in stdout.
  - The summary line `=+ (.*) in [\d.]+s` (pytest `-q` also prints it without `=`), giving `N passed`.
  - For a non-pytest result: empty sets, `passed=None`.
- **`test_command`:** for pytest, `[py, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-rfE",
  "--continue-on-collection-errors"]`.

- [ ] **Step 1: Write the failing tests.**
  - `test_parse_failed_and_error_lines`: synthetic stdout with 2 FAILED, 1 ERROR module, and the summary `2 failed, 5
    passed, 1 error in 0.3s` → failing has 3 IDs, collection_errors has 1, passed == 5.
  - `test_parse_ignores_reason_suffix`.
  - `test_summary_three_ids_then_ellipsis`: 5 IDs →
    `"5 failing: a, b, c, …"` (sorted IDs).
  - `test_summary_no_ids_uses_exit_code` → `"exit 2"` / `"exit 1, timed out"`.
  - `test_baseline_record_tail_scrubbed_and_capped`: a 10000-char output containing a fake `AKIA…` key → `output_tail`
    is at most 4000 chars with the key redacted.
  - `test_test_command_pytest_flags`.
  - `test_orchestrator_hold_reason_names_failing_tests`: a fake sandbox returns rc 1 with 2 FAILED lines → the item
    verdict is `HOLD - existing tests fail before any change (2 failing: t::a, t::b)`, and the run record carries
    `baseline.failing`.
- [ ] **Step 2:** Run `pytest tests/test_test_outcome.py tests/test_remediate_baseline.py -q`. Expected: FAIL.
- [ ] **Step 3:** Implement. Use the existing scrubber (`aegis/inference` `scrub`; find it with `grep -rn "def scrub"
  aegis`).
- [ ] **Step 4:** Run the same, plus the full suite. Expected: PASS. Tests that pin the exact old test command or
  HOLD string must be updated to the new values: list them in the report.
- [ ] **Step 5: Commit.** `feat(remediate): record why baseline tests fail`

### Task 2: `git` in the Python sandbox image

**Files:**
- Modify: `docker/sandbox-python.Dockerfile`, `aegis/data/sandbox-python.Dockerfile`
- Test: `tests/test_sandbox_image.py` (or wherever the Dockerfile sync test lives: `grep -ln "sandbox-python.Dockerfile" tests`)

- [ ] **Step 1: Write the failing test.** `test_python_sandbox_image_has_git`: the Dockerfile installs `git` with
  `apt-get install -y --no-install-recommends git`, with `rm -rf /var/lib/apt/lists/*` in the same `RUN`, before the
  `USER sandbox` line.
- [ ] **Step 2:** Run it. Expected: FAIL.
- [ ] **Step 3:** Edit both Dockerfiles identically. Add a comment line explaining why: real test suites call `git`.
- [ ] **Step 4:** Run the image tests. Expected: PASS. If Docker is available, build with `docker build -t
  aegis-sandbox-python:local - < docker/sandbox-python.Dockerfile`, then run `docker run --rm --network none
  aegis-sandbox-python:local git --version`. Expected: a version line.
- [ ] **Step 5: Commit.** `feat(sandbox): git in the Python sandbox image`

### Task 3: Dependency planner handles real manifests

**Files:**
- Modify: `aegis/deps.py` (`_REQ_SKIP` / `_requirement_files` at lines 55–58 and 240–249; `_check_requirement` at
  176–188; `_parse_req_file` at 204–238; `_pyproject_reqs` at 251–288)
- Test: `tests/test_deps.py` (existing; add tests there)

**Interfaces:**
- **Requirement files.** Consider `requirements.txt`, plus files whose name (or a `requirements/` file name) contains
  a test-type token: `test`, `tests`, `testing`, `dev`, `ci`. Other `requirements-*.txt` files (for example
  `-integrations`, `-gpu`, `-windows`) are skipped and listed in the plan as `skipped_sources` (new `DepPlan` field
  with default `()`, recorded in the run record's `dependencies`).
- **Dependency groups.** Include only groups whose normalized name is in `_TEST_EXTRAS`, plus the groups they
  include. Today every group is included.
- **Self-reference.**
  - A requirement line or `-e` option whose target is the project itself (`.`, `./`, `.[a,b]`, `-e .`, `-e .[a]`,
    `-e ./`) expands to the project's static `[project].dependencies` plus the named extras' items.
  - It is refused only if pyproject's dependencies are dynamic (existing message) or absent (`"<file>:<line>:
    self-reference '<req>' but pyproject.toml declares no static dependencies"`).
  - `-e` or a path that points anywhere else is still refused with the existing messages.
  - Expansion happens at most once per run (a `seen` guard), so `.` listed twice adds the deps once.
- **Options.** A line that is only a section header such as `[options]` is skipped and logged in `skipped_lines`
  (new `DepPlan` field, default `()`) instead of failing the parse. Index, link and other unsafe options are still
  refused.

- [ ] **Step 1: Write the failing tests** (each builds a tmp repo):
  - `test_integrations_requirements_file_skipped` (flyto-core shape: `requirements.txt` +
    `requirements-integrations.txt` containing `.[ai]`) → plan OK, `skipped_sources` lists the integrations file.
  - `test_editable_self_reference_expands` (securesystemslib shape: `requirements-dev.txt` with `-e .` plus `pytest`;
    pyproject static deps `["cryptography>=40"]`) → requirements include `cryptography>=40` and `pytest`.
  - `test_self_reference_with_extras_expands`.
  - `test_self_reference_dynamic_deps_refused`.
  - `test_editable_other_path_still_refused` (`-e ../lib`).
  - `test_only_test_dependency_groups_included` (apprise shape: groups `dev` and `windows = ["pywin32"]` → no
    pywin32).
  - `test_section_header_line_skipped`.
  - `test_requirements_dir_files_filtered`.
- [ ] **Step 2:** Run `pytest tests/test_deps.py -q`. Expected: FAIL.
- [ ] **Step 3:** Implement. Update the module docstring's refusal list.
- [ ] **Step 4:** Run `pytest tests/test_deps*.py -q` plus the full suite. Expected: PASS.
- [ ] **Step 5: Commit.** `fix(deps): resolve real-world manifests (self-reference, test-only groups and files)`

### Task 4: Opt-in tolerance for tests already failing (format 1.4, verifier policy)

**Files:**
- Modify: `aegis/remediate/orchestrator.py` (the baseline block; every `_run_tests(...).passed` judgment at lines
  ~495, 601–617: the patched tree, differential tests against the unpatched tree, mutants); `Orchestrator.__init__`
  (new `max_baseline_failures: int = 0`); bundle assembly (find where `"format"` / `rollout` are set:
  `grep -rn "\"1.3\"" aegis`)
- Modify: `aegis/cli.py` (`remediate` and `qualify`: `--max-baseline-failures N`, int ≥ 0, default 0)
- Modify: `tools/aegis-verify.py` (accept 1.4; `--max-baseline-failures`; check `policy_baseline_failures`; usage
  text), `aegis/cli.py` `verify-bundle` if it shares the code
- Modify: `docs/ATTESTATION-FORMAT.md` (format 1.4 field), `examples/verify/` (add `good/baseline-failures-1.4.json`
  generated by a script or test helper, plus its README line)
- Test: `tests/test_baseline_tolerance.py`; verifier tests (existing file: `grep -ln "require-rollout" tests`)

**Interfaces:**
- **Consumes:** Task 1 `TestOutcome`, `parse`.
- **Produces:** `Orchestrator._judge(result, known: frozenset[str]) -> bool`:
  - true when the run is acceptable, i.e. not timed out and either rc == 0, or (pytest, rc == 1, and `failing ⊆
    known`);
  - with `known` empty it equals today's `result.passed`.
- **Baseline acceptance:**
  - the baseline is "usable with known failures" when `max_baseline_failures > 0`, rc ∈ {0, 1}, not timed out,
    `0 < failing_total ≤ max_baseline_failures`, `passed ≥ 1`, and the command is pytest;
  - `known = failing` is then used by every later judgment in the run;
  - otherwise the existing HOLD path runs, with Task 1's reasons and the cap and no-test strings from Global
    Constraints.
- **Differential tests on the unpatched tree.** The new tests must fail there, judged as: `outcome.failing − known`
  contains at least one of the new tests' node IDs (prefix match on the new test file paths). An unpatched run that
  only fails known tests means the new tests did not detect anything, which is a reject (same as today's "unpatched
  passes").
- **Mutants.** A mutant is killed iff `not _judge(mutant_result, known)`.
- **Bundle.** When `known` is non-empty, format `"1.4"` plus `baseline_failures` (Global Constraints); otherwise
  unchanged.
- **Run record.** `baseline.known_failures_tolerated: bool`.

- [ ] **Step 1: Write the failing tests.**
  - `test_default_zero_holds_as_today`.
  - `test_cap_allows_and_signs_list`: a fake sandbox gives baseline rc 1 with 2 FAILED and 10 passed; with cap 5 the
    item proceeds. A SHIP bundle is format 1.4 with `baseline_failures.count == 2`, the sorted tests, and the sha3.
  - `test_cap_exceeded_holds_with_reason`.
  - `test_no_test_passed_holds_even_with_cap`.
  - `test_mutant_breaking_only_known_failure_survives`.
  - `test_mutant_breaking_other_test_killed`.
  - `test_differential_must_fail_on_its_own_ids`.
  - `test_patched_run_new_failure_rejected`.
  - `test_go_rust_never_tolerate` (non-pytest command → strict).
  - Verifier tests:
    - `test_verify_1_4_rejected_by_default`;
    - `test_verify_1_4_accepted_with_flag_at_count`;
    - `test_verify_1_4_rejected_below_count`;
    - `test_verify_1_3_counts_as_zero`;
    - `test_verify_unknown_1_5_still_fails`;
    - the existing good/bad examples still verify as before.
- [ ] **Step 2:** Run the new and verifier test files. Expected: FAIL.
- [ ] **Step 3:** Implement. Keep `_judge` the single place that decides pass or fail.
- [ ] **Step 4:** Run them, plus `pytest -q tests/test_remediate*.py tests/test_qualify.py tests/test_verify*.py`, plus
  the full suite. Expected: PASS.
- [ ] **Step 5: Commit.** `feat(remediate): opt-in tolerance of baseline-failing tests, signed as bundle format 1.4`

---

**After the tasks (controller, no subagent):**
- Rebuild the local sandbox image from the branch.
- Re-run the no-model dry runs on agent-link, flyto-core, securesystemslib, meridian, Open-Case and castor: once with
  the default cap, once with `--max-baseline-failures 10`.
- Report which items now reach "awaiting an answer", meaning they would call the model.
