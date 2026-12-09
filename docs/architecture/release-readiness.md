# ContextGuard (`odin`) Release Readiness & Rollback Classifier

*Step 4 (M9): multi-dimensional release readiness and deterministic rule-based rollback classification.*

## 1. Separate Dimensions (Never One Combined Score)

`GET /v1/releases/{id}/readiness` (`compute_readiness`) evaluates and returns explicit, separate dimensions in `dimensions` (persisted append-only in `readiness_assessment`):

- `ready` (`bool`): `true` **only** when `blocker_count == 0` **and** `unknown_count == 0`.
- `blocker_count` (`int`) + `blockers[]`: concrete violations (decision verdict `hold` or validity `invalid`, open `blocker`/`critical` findings, failed `test_result`, or `irreversible` rollback without an approved human `rollback_exception`).
- `unknown_count` (`int`) + `unknowns[]`: missing/stale/unverified prerequisites (no decision, `potentially_stale`/`unknown` decision, missing/stale `test_result`, missing/unparsed rollback analysis, missing required release approval).
- `freshness_oldest_age_seconds` (`float | null`): age of the oldest active Evidence on the Change.
- `evidence_confidence` (`float | null`): average confidence of active Evidence.

Every blocker and unknown includes its `key`, `source`, and plain-language `reason`. No composite percentage or single readiness score is computed or displayed.

## 2. Deterministic Rollback Classifier (`intelligence/decision-drift/rollback.py`)

`POST /v1/releases/{id}/rollback-analysis` parses SQL migration statements (stripping `--` and `/* ... */` comments) and/or explicit change item descriptions against ordered regex rule tables:

| Classification | Rules |
| --- | --- |
| `irreversible` *(wins over reversible)* | `DROP TABLE`, `DROP COLUMN`, `DROP SCHEMA/DATABASE/TYPE`, `TRUNCATE`, `DELETE FROM`, `ALTER COLUMN ... TYPE` (destructive type rewrite), `UPDATE ... SET` (in-place data rewrite without backup), or explicit irreversible flags. |
| `reversible` | `CREATE TABLE`, `CREATE [UNIQUE] INDEX`, additive nullable or defaulted `ALTER TABLE ... ADD COLUMN`, `CREATE [OR REPLACE] VIEW/FUNCTION/TRIGGER/TYPE`, `GRANT`/`REVOKE`/RLS policies, or explicit additive flags. |
| `unknown` | Any empty, unparsed, or unrecognized statement/item — **never assumed reversible**. |

### Human Rollback Exception Workflow

- When `classification == 'irreversible'`, `run_rollback_analysis` automatically opens a `pending` `approval_request` (`approval_type = 'rollback_exception'`, `release_id`).
- Release readiness remains blocked (`ready: false`, `rollback_irreversible` blocker) until a human approves that exception via `POST /v1/approvals/{id}/decide` with an explicit reason (audited). Agent tokens are rejected.

### Honest Limits of the Rule-Based Classifier

- Static regex matching does not execute a full SQL AST parser or inspect live table row counts/locks (e.g., lock contention from `CREATE INDEX` without `CONCURRENTLY` or custom PL/pgSQL functions performing hidden `DELETE`s inside a `CREATE FUNCTION` body are not detected). Unrecognized statements default safely to `unknown`.
