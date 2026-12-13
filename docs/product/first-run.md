# First-Run Experience — ContextGuard (`odin`)

ContextGuard works on **any** Jira issue on a fresh site — even with no Confluence pages linked, no repository registered, and no Acceptance Criteria heading.

## 1. Empty States (Zero Hallucinations)
- **No `Acceptance criteria` heading**: Displays an explicit empty state with a formatting example (`Acceptance criteria / 1. ...`) and never invents criteria.
- **No linked Confluence pages**: Shows `No linked pages` and refreshes only the Jira issue.
- **No registered repository**: Explains static indexing and offers the one-click **Register repo & create ingest token** form.

## 2. One-Click `[SAMPLE]` Scenario
Click **Load sample data** on any Jira issue panel (`POST /v1/admin/sample-data?change_id=<id>`) to populate clearly labelled `[SAMPLE]` records for that Change only:
1. Two `[SAMPLE]` agents with an exclusive lease collision (`lease_conflict`) and a blocked stale write (`stale_fencing_token`).
2. A `[SAMPLE]` Go decision that drifts to `invalid` with an exact explanation.
3. Base + head dependency graph snapshots loaded from a committed fixture (no local indexer run needed) showing a hidden dependency and a commit-attributed rule violation.
4. Sample requirements (one `traced`, one `gap`, one `ambiguous`) derived from sample text shown in the UI — never written into Jira.
5. A `[SAMPLE]` release with one irreversible SQL migration (`DROP COLUMN`).

Click **Remove sample data** (`DELETE /v1/admin/sample-data?change_id=<id>`) at any time to delete **only** `[SAMPLE]` rows via `odin_remove_sample_data(...)` (`SECURITY DEFINER`, tenant-scoped). Real evidence and the append-only audit chain are never modified or deleted; sample audit events remain flagged with `"sample": true` and a removal tombstone event is appended.
