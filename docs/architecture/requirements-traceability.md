# Requirements, Ambiguity Detection, and Traceability (Step 7)

## Overview

ContextGuard (`odin`) extracts versioned, deterministic requirements from already-fetched Jira issue evidence (normalized ADF-to-text), detects ambiguous or untestable criteria using an English-only rule and lexicon engine, and builds a traceability matrix linking acceptance criteria to code changes and explicit test coverage markers.

**Zero LLM calls** are used in this pipeline. Original Jira issue text is never mutated and requirements are never invented.

## 1. Requirements Parsing (`intelligence/intent`)

- Input: normalized Jira issue text from the latest `jira_issue` Evidence row for the Change.
- Sections recognized (with or without markdown `#` headings and optional trailing `:`):
  - `Goal` / `Objective`
  - `Non-goals` / `Out of scope`
  - `Constraints` / `Assumptions`
  - `Acceptance criteria`
- Criteria under `Acceptance criteria` (numbered `1. `, `1) `, or bulleted `- `, `* `, `• `, including nested continuation lines) receive stable IDs `<ISSUE>#AC<n>` and exact `[span_start, span_end)` offsets into the normalized text such that `normalized_text[span_start:span_end] == req.text`.
- If no `Acceptance criteria` heading is present, zero criteria are returned (never invented).
- Snapshots are stored as insert-only versions in `intent_snapshot` (`draft` -> `confirmed` by a human). If the Jira evidence text/version changes after confirmation, a new version is created with `criteria_diff` and status flips to `needs_reconfirmation`.

## 2. Deterministic Ambiguity Detector

| Rule ID | Severity | Trigger | Example |
| :--- | :--- | :--- | :--- |
| `untestable_no_threshold` | `high` | Performance word (`fast`, `quick`, `quickly`, `responsive`, `low latency`, `high throughput`) without a numeric threshold + unit | `"Token refresh should be fast."` (flagged); `"within 60 seconds"` / `"after 7 days"` (NOT flagged) |
| `vague_term` | `medium`/`high` | Lexicon terms (`slow`, `easy`, `simple`, `user-friendly`, `robust`, `scalable`, unqualified `secure`, `reliable`, `appropriate`, `reasonable`, `as needed`, `etc.`, `and/or`, `TBD`) | `"UI must be user-friendly"` |
| `unmeasurable_should` | `medium` | `"should"` without a measurable threshold or observable outcome verb | `"The service should behave well"` |
| `missing_observable_outcome` | `medium` | Criterion has neither an observable action verb nor a numeric threshold | `"Better UX"` |
| `security_missing_failure_behavior` | `high` | Security trigger (`revoked`, `unauthorized`, `invalid token`, etc.) without a failure behavior (`reject`, `deny`, `401`, `403`, `block`, etc.) | `"Handle revoked tokens"` (flagged); `"A revoked refresh token must be rejected within 60 seconds"` (NOT flagged) |
| `conflicting_numeric_thresholds` | `high` | Two criteria in the same issue specify different numeric thresholds for the same cue (e.g. expiry) | `"expire after 7 days"` vs `"expire after 30 days"` |

Every finding records the exact passage, character span, clarification question quoting the passage, and a labelled template suggestion using `<placeholder>` tokens only (never guessed values). Humans resolve questions via `POST /v1/clarifications/{id}/resolve` (`clarified` or `dismissed`, audited).

## 3. Traceability Matrix & States

- **Tests (`covers` markers)**: Extracted statically by `odin-index` from Python `@pytest.mark.covers("KAN-1#AC1")` decorators and JS/TS `covers("KAN-1#AC1")` call arguments matching the strict regex `^[A-Z][A-Z0-9]{1,15}-[0-9]{1,8}#AC[1-9][0-9]*$`. Comments and non-matching strings are ignored.
- **Implementation**: Changed code symbols from commits referencing the issue key are linked as `inferred` candidates (via test `covers` -> static `imports`/`calls` -> changed code symbol, or via `requirement_trace_link`) until a human confirms them (`confirmed`). Unmapped changed symbols are reported in `orphan_changes`.
- **Per-criterion states**:
  - `ambiguous`: criterion has one or more open clarification questions.
  - `traced`: no open clarifications, `covers` marker present, and implementation present (`inferred` or `confirmed`).
  - `partial`: no open clarifications, `covers` marker present, no mapped implementation yet.
  - `gap`: no open clarifications and no `covers` marker (missing test evidence is always a visible gap, even if code changed).
- **Decision integration**:
  - Idempotent `finding` rows (`requirement_ambiguous`, `requirement_untested`) feed `no_open_findings`.
  - Decision condition `requirements_traced` (`params: {allowed_states, ignore_list}`) evaluates to `unknown` if no snapshot exists, `violated` if any non-ignored criterion is outside `allowed_states`, and `satisfied` otherwise.

## 4. Honest Limits

1. **English only**: Lexicon and verb rules apply to English issue text.
2. **Heuristic rules**: Deterministic pattern matching can miss domain-specific ambiguity or flag colloquial phrasing; findings are suggestions for humans, never automated rewrites.
3. **Explicit markers required**: Test coverage relies on explicit `@pytest.mark.covers(...)` / `covers(...)` markers; unmarked tests are not guessed.
4. **Inferred code links**: Code-to-requirement associations are explicitly labelled `inferred` until a human confirms them.
5. **No runtime coverage**: Static AST inspection only; no test execution or line-coverage instrumentation.
