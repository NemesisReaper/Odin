# ContextGuard (`odin`) Connectors, Events & Sync Architecture

*Step 2 (M2): Jira & Confluence read connectors, Forge Remote event ingestion, Postgres job queue, and freshness tracking.*

## 1. Auth Model

- **User-initiated reads (`x-forge-oauth-user`)**:
  - `POST /v1/changes/{id}/sources/refresh` and retrieval-time access re-checks on `GET /v1/changes/{id}/evidence` use the signed-in caller's `x-forge-oauth-user` token (`endpoint.auth.appUserToken.enabled: true` on `odin-api-endpoint`, scope `read:app-user-token`).
  - Atlassian enforces that exact user's Jira and Confluence permissions. `401`/`403`/`404` responses map uniformly to `permission_denied` so inaccessible items are never reported as `source_verified = true` and existence is never leaked.
  - Tokens live only in memory for outbound `httpx` requests and are **never** written to PostgreSQL (`audit_event`, `event_inbox`, `job_queue`, `connector_health`) or logs.
- **Event triggers (no OAuth token)**:
  - `odin-events-endpoint` (`/v1/events/forge`) authenticates via the Forge Invocation Token (FIT) only (`appUserToken: false`, `appSystemToken: false`).
  - It stores only identifiers, timestamps, and version metadata in `event_inbox` — never raw descriptions or page bodies.
- **ID-only Confluence reads**:
  - Confluence pages are fetched strictly by numeric page ID (`GET /wiki/api/v2/pages/{id}?body-format=atlas_doc_format`) extracted from explicit links in the Jira issue's ADF description/comments or Jira remote links (`/rest/api/3/issue/{key}/remotelink`). No space or title lookups (`read:space:confluence` is not requested).

## 2. Event Flow & 5-Second Ack Rule

```mermaid
sequenceDiagram
    participant Atlassian as Jira / Confluence
    participant Forge as Forge Trigger
    participant API as FastAPI (/v1/events/forge)
    participant DB as Postgres (RLS)
    participant Worker as odin-worker (odin_app)

    Atlassian->>Forge: avi:jira:updated:issue / avi:confluence:updated:page
    Forge->>API: POST /v1/events/forge (FIT)
    API->>DB: INSERT event_inbox (ON CONFLICT dedupe) + INSERT job_queue
    API-->>Forge: 202 Accepted (< 5s, zero Atlassian calls)
    Worker->>DB: odin_claim_next_job() (FOR UPDATE SKIP LOCKED)
    Worker->>DB: set_config('odin.tenant_id', job.tenant_id, true)
    Worker->>DB: Mark matching Evidence + linked Changes `stale`, write audit_event
```

- **Fast ack (< 5s)**: `POST /v1/events/forge` verifies the FIT, ignores `selfGenerated: true`, extracts metadata only, deduplicates on `(tenant_id, dedupe_key)` in `event_inbox`, enqueues a `process_source_event` row in `job_queue`, and returns `202` (or `200` on redelivery duplicate) with zero outbound HTTP calls.
- **Trigger split**: Forge's `filter.ignoreSelf: true` is supported only on Jira events (`forge lint` rejects it on Confluence events). `apps/forge/manifest.yml` therefore declares `odin-jira-events` (with `filter.ignoreSelf: true`) and `odin-confluence-events` (filtered on `selfGenerated: true` in the backend).

## 3. Postgres Job Queue Semantics (`services/api/worker.py`)

- Backed by `job_queue` using `SELECT ... FOR UPDATE SKIP LOCKED` inside `odin_claim_next_job(worker_id)` (`SECURITY DEFINER`, `SET search_path = public, pg_temp`). No Redis.
- The worker runs strictly as `odin_app` (`NOSUPERUSER`, `NOBYPASSRLS`) and immediately opens a `tenant_transaction(engine, job.tenant_id)` (`set_config('odin.tenant_id', ..., true)`) before touching any tenant data.
- **Retries & dead-letter**: Failed jobs are rescheduled with bounded exponential backoff (`min(2 * 2^(attempts-1), 300)` seconds, computed on PostgreSQL's `now()`) up to `max_attempts` (default `5`), then moved to `dead_letter` (along with the corresponding `event_inbox` row) and audited (`worker.job.dead_letter`).

## 4. Freshness Rules & Retrieval-Time Access Check

- `sync_status_enum`: `fresh`, `stale`, `unknown`, `error`.
- **On refresh**:
  - Unchanged `(content_hash, source_version)` updates `last_verified_at` and resets `sync_status = 'fresh'` without creating duplicate Evidence.
  - Changed content/version expires the previous Evidence (`valid_until = now()`) and inserts a new versioned row.
  - Only a successful authorized Jira fetch sets `change.source_verified = true` and updates `change.title`.
- **On source-changed event**:
  - Worker marks active Evidence matching `(source_type, source_external_id)` and every Change matching directly or linked via `change_evidence` as `stale` with `stale_reason` and `stale_since`, and appends a `sync.marked_stale` audit event.
  - **Step 4 decision-drift integration (zero outbound Atlassian HTTP calls)**: if `avi:jira:updated:issue` includes a `changelog.items` status transition (`field == "status"`, `toString`), the worker records a `jira_status` `source_observation` (`source_origin='event'`). If `avi:confluence:updated:page` includes `content.version.number`, the worker records a `source_version` observation. It then calls `reevaluate_decisions_for_source(..., trigger_source='event')`. Non-status Jira updates only mark Evidence stale so dependent conditions flip to `unknown` (`potentially_stale`) until a user refresh.
- **Periodic reconciliation**:
  - Every `WORKER_RECONCILE_INTERVAL_SECONDS` (default 300s), `reconcile_freshness_once` marks `fresh` items whose `last_verified_at` is older than `FRESHNESS_STALE_AFTER_SECONDS` (default 3600s) as **`unknown`**. `unknown` stays `unknown` until a real authorized refresh succeeds; missing data is never treated as `fresh`.
- **Retrieval-time access re-check**:
  - `GET /v1/changes/{id}/evidence` verifies the caller's `x-forge-oauth-user` token can still view each source. If access cannot be confirmed, `excerpt` is omitted (`null`) and `access_verified` is `false` (metadata only).

## 5. Rate-Limit & Timeout Handling (`services/api/atlassian.py`)

- **Per-call timeout**: `5.0s` (`ATLASSIAN_CALL_TIMEOUT_SECONDS`).
- **Total refresh budget**: `18.0s` (`ATLASSIAN_REFRESH_BUDGET_SECONDS`), keeping `POST /v1/changes/{id}/sources/refresh` under 20s and safely inside Forge's 25s UI `invokeRemote` timeout.
- **Payload cap**: `2 MiB` max response size (`ATLASSIAN_MAX_RESPONSE_BYTES`).
- **HTTP 429 backoff**: Honors numeric `Retry-After` (capped at `4.0s`) or exponential backoff (`0.5s`, `1.0s`, `2.0s`, `4.0s`), aborted early if the retry would exceed the remaining refresh budget.
