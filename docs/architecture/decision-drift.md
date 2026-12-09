# ContextGuard (`odin`) Decision Drift Architecture

*Step 4 (M9): continuous deterministic re-evaluation of human Go / Hold / Risk Accepted decisions.*

## 1. Core Principles & Tri-State Semantics

- **Condition results (`condition_result_enum`)**: `satisfied`, `violated`, `unknown`.
  - Missing data, stale evidence, denied access, expired attestations, or unreachable sources **always** evaluate to `unknown`, never `satisfied`.
- **Decision validity (`decision_validity_enum`)**: computed purely from required conditions (`compute_decision_validity`):
  - No conditions -> `unknown`
  - Any required condition `violated` -> `invalid`
  - Otherwise, any required condition `unknown` -> `potentially_stale`
  - Otherwise, all required conditions `satisfied` -> `valid`
- **Human-only verdicts**: The system **never** alters a decision's verdict (`go`, `hold`, `risk_accepted`). It only transitions validity, records a structured explanation + audit event, and opens a deduplicated `reassessment_task`. A new verdict requires a human caller via `POST /v1/decisions/{id}/supersede` with optimistic concurrency (`if_version`).
- **Immutability**: `decision` core fields (`verdict`, `rationale`, `decided_by`, `decided_at`, `version`) are protected by `trg_decision_core_immutable`. `decision_condition`, `condition_evaluation`, `decision_validity`, and `source_observation` are strictly insert-only (`SELECT, INSERT` only for `odin_app` plus `trg_*_immutable`).

## 2. Pluggable Evaluator Registry (`intelligence/decision-drift`)

| Type | Observation Needed | Default Freshness | Rules |
| --- | --- | --- | --- |
| `jira_issue_status` | `jira_status` observation / evidence for `params.issue_key` | 24h | In `allowed_statuses` -> `satisfied`; else `violated`; missing/stale/aged -> `unknown`. |
| `source_version_unchanged` | `source_version` / `content_hash` for `(source_type, source_external_id)` vs captured `baseline` | 24h | Version or hash differs -> `violated`; matches & fresh -> `satisfied`; missing/stale/aged -> `unknown`. |
| `evidence_fresh` | Active `evidence` on Change (optionally filtered by `evidence_type`) | `params.max_age_hours` | `sync_status == 'fresh'` and age <= limit -> `satisfied`; else `unknown`. |
| `test_result_pass` | Latest `evidence_type = 'test_result'` on Change | 24h | `passed: true` / `status: pass` -> `satisfied`; `false`/`fail` -> `violated`; missing/stale/ambiguous -> `unknown`. |
| `no_open_findings` | Open rows in `finding` for Change | N/A | Any open finding with `severity >= max_severity` -> `violated`; else `satisfied`. |
| `approval_recorded` | Human `approval_request` (`decided_by_human == true`, `execution_id IS NULL`) | N/A | Approved by human -> `satisfied`; rejected -> `violated`; pending/agent -> `unknown`. |
| `manual_attestation` | Manual `source_observation` with `expires_at` | `expires_at` | `attested: true` & unexpired -> `satisfied`; `false` -> `violated`; missing/expired -> `unknown`. |

## 3. Observation Sources & Verified Event Payload Behavior

Verified against Atlassian's [Jira Events Reference](https://developer.atlassian.com/platform/forge/events-reference/jira/) (Last updated Nov 13, 2026, checked 2026-12-10):

- **User-initiated refresh (`POST /v1/changes/{id}/sources/refresh`)**: Uses `x-forge-oauth-user` to record `jira_status` and `source_version` observations for the Change's Jira issue, linked Confluence pages (ID-only), and any additional Jira issues referenced by `jira_issue_status` conditions on current decisions, then re-evaluates.
- **`avi:jira:updated:issue` events (no OAuth token, zero outbound HTTP)**:
  - **Status transitions ARE present in the verified event payload**: `changelog.items[]` includes `field == "status"` with human-readable `fromString` and `toString`. When present, the worker records a `source_observation` (`obs_key='jira_status'`, `source_origin='event'`) and re-evaluates immediately.
  - **Non-status Jira updates**: Do not carry full verified content/fields; the worker marks existing Evidence `stale`, causing affected conditions (`evidence_fresh`, `source_version_unchanged`) to evaluate to `unknown` (`potentially_stale`) until a user refresh.
- **`avi:confluence:updated:page` events (no OAuth token, zero outbound HTTP)**:
  - Carries `content.id` and `content.version.number`. When `content.version.number` differs from a decision's captured baseline, `source_version_unchanged` immediately evaluates to `violated` (`invalid`) with the exact version delta; otherwise stale-marking flips freshness conditions to `unknown` (`potentially_stale`).

## 4. Structured Explanation Format & Concurrency

- Each `decision_validity` row stores an `explanation` array of changed conditions:
  `{condition, type, from, to, observed, source, source_version, observed_at, reason}`.
- `evaluate_decision(...)` acquires a per-`(tenant_id, decision_id)` transaction-scoped advisory lock (`pg_advisory_xact_lock`), refuses to let an older `now` overwrite a newer `decision_validity.computed_at`, and is a strict no-op when nothing changed.
