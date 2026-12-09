# ContextGuard (`odin`) Foundation Data Model

*Migration: `infra/migrations/versions/0002_foundation.py` (PostgreSQL 16 + `pgvector`).*

## 1. Tenancy & Core Entities

A **tenant** corresponds to one Forge installation, keyed uniquely by verified Forge Invocation Token (FIT) claims: `(cloud_id, installation_id, environment)`. Every table uses an internal UUID primary key (`gen_random_uuid()`); external Atlassian identifiers (`cloud_id`, `installation_id`, Jira issue keys, account IDs, etc.) are always stored in separate columns.

```mermaid
erDiagram
    tenant ||--o{ project : owns
    tenant ||--o{ repository : owns
    tenant ||--o{ app_user : owns
    tenant ||--o{ change : owns
    tenant ||--o{ evidence : owns
    tenant ||--o{ audit_event : owns
    tenant ||--o{ task : owns
    tenant ||--o{ assessment : owns
    tenant ||--o{ idempotency_key : owns
    tenant ||--o{ run_provenance : owns
    project ||--o{ repository : groups
    project ||--o{ change : scopes
    repository ||--o{ change : scopes
    change ||--o{ change_evidence : links
    evidence ||--o{ change_evidence : linked_by
    change ||--o{ task : triggers
    change ||--o{ assessment : evaluated_by
    task ||--o{ run_provenance : records
```

### Table Summary

| Table | Purpose | Key Constraints & Indexes |
| --- | --- | --- |
| `tenant` | Forge installation identity (`cloud_id`, `installation_id`, `site_url`, `environment`, `status`). | `UNIQUE (cloud_id, installation_id, environment)` |
| `project` | External Jira project / Confluence space reference. | `UNIQUE (tenant_id, source_type, external_id)`, `IX (tenant_id, key)` |
| `repository` | External Bitbucket repository reference. | `UNIQUE (tenant_id, source_type, external_id)`, `IX (tenant_id, project_id)` |
| `app_user` | Tenant-scoped user identity (`external_account_id` = Atlassian account ID). | `UNIQUE (tenant_id, external_account_id)` |
| `change` | Unit of engineering change (`source_type`, `source_external_id`, `source_verified` default `false`, `status`, `version` for optimistic concurrency). Frontend-supplied keys remain `source_verified = false` until a connector confirms them. | `UNIQUE (tenant_id, source_type, source_external_id)`, `IX (tenant_id, source_external_id)`, `IX (tenant_id, created_at DESC)` |
| `evidence` | Excerpt + hash + temporal validity (`observed_at`, `valid_from`, `valid_until`), typed via `evidence_type_enum`, optional `confidence` (`0..1`), `provenance` JSONB, `access_scope`. Stores excerpts and hashes only, never full source documents. | `CHECK (confidence IS NULL OR confidence BETWEEN 0 AND 1)`, `IX (tenant_id, source_type, source_external_id)`, `IX (tenant_id, evidence_type)` |
| `change_evidence` | Many-to-many link between `change` and `evidence` (carries `tenant_id` for RLS). | `PK (tenant_id, change_id, evidence_id)`, `IX (tenant_id, evidence_id)` |
| `audit_event` | Append-only, per-tenant hash-chained audit trail (`seq`, `actor_*`, `action`, `target_*`, `outcome`, `trace_id`, `request_id`, `evidence_ids[]`, redacted `payload`, `prev_hash`, `hash`). | `UNIQUE (tenant_id, seq)`, `IX (tenant_id, target_type, target_id, seq DESC)`, `IX (tenant_id, trace_id)` |
| `task` | Async/background work item linked to a `change`. | `IX (tenant_id, status)`, `IX (tenant_id, change_id)` |
| `assessment` | Structured evaluation attached to a `change` with `evidence_ids[]`. | `IX (tenant_id, change_id)` |
| `idempotency_key` | Per-tenant idempotency cache (`key`, `request_fingerprint`, `response_status`, `response_body`). | `UNIQUE (tenant_id, key)` |
| `run_provenance` | Thin provenance record for agent runs (`agent_ref`, `task_id`, `model_id`, `prompt_template_version`, `context_snapshot_ids[]`, `tool_schema_hashes`, `patch_hashes`, `environment`). | `IX (tenant_id, task_id)`, `IX (tenant_id, created_at DESC)` |
| `event_inbox` *(0003)* | Deduplicated metadata-only inbox for Forge source-change events (`dedupe_key`, `event_type`, `source_type`, `source_external_id`, `status`, `attempts`, `payload_ref`). | `UNIQUE (tenant_id, dedupe_key)`, `IX (tenant_id, status, received_at)` |
| `job_queue` *(0003)* | Postgres-backed async job queue (`job_type`, `status`, `payload`, `attempts`, `max_attempts`, `run_after`, `locked_at`, `locked_by`, `last_error`). Claimed via `odin_claim_next_job()` (`FOR UPDATE SKIP LOCKED`). | `IX (status, run_after, created_at)`, `IX (tenant_id, status, run_after)` |
| `connector_health` *(0003)* | Per-tenant, per-source sync health (`last_event_received_at`, `last_successful_refresh_at`, `last_error`, `last_error_at`). | `UNIQUE (tenant_id, source_type)` |

### `sync_status_enum` *(0003)*

`fresh`, `stale`, `unknown`, `error` — added to `change` (with `last_verified_at`, `source_version`, `stale_reason`, `stale_since`) and `evidence` (with `last_verified_at`, `stale_reason`, `stale_since`).

### `evidence_type_enum`

`direct_observation`, `explicit_human_statement`, `approved_decision`, `code_derived_fact`, `test_result`, `agent_inference`, `historical_outcome`.

---

## 2. PostgreSQL Role Model & Row-Level Security (RLS)

### Roles

| Role | Privileges | Purpose |
| --- | --- | --- |
| `odin` (owner) | Owns all tables and functions; runs Alembic migrations (`MIGRATION_DATABASE_URL`). | Schema migrations only. Never given to the running API container. |
| `odin_app` (runtime) | `LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS`. `SELECT` on `tenant`; `SELECT, INSERT, UPDATE` on mutable tenant tables; `SELECT, INSERT` only on `audit_event`; `EXECUTE` on `odin_provision_tenant(...)`. | Exclusively used by `services/api` (`DATABASE_URL`). |
| `odin_audit_maint` | `LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS`. `SELECT, UPDATE, DELETE` on `audit_event` only; exempt from `trg_audit_event_immutable`. | Used solely by tamper-detection integration tests. |

### RLS Policy

Every table (`tenant` and all 11 tenant-owned tables) has **both** `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY`:

```sql
-- On every tenant-owned table:
USING (tenant_id = NULLIF(current_setting('odin.tenant_id', true), '')::uuid)
WITH CHECK (tenant_id = NULLIF(current_setting('odin.tenant_id', true), '')::uuid)
```

- Every API request opens a transaction via `tenant_transaction(engine, ctx.tenant_id)` which executes `SELECT set_config('odin.tenant_id', :tenant_id, true)` (transaction-local).
- If `odin.tenant_id` is unset or empty, `NULLIF(..., '')::uuid` evaluates to `NULL`, so `tenant_id = NULL` is false: **all reads return 0 rows and all writes fail with a privilege/RLS violation**.
- Tenant provisioning happens inside the auth dependency via `odin_provision_tenant(...)`, a `SECURITY DEFINER` function with `SET search_path = public, pg_temp`, so `odin_app` can upsert a verified installation without ever being able to enumerate `tenant`.

---

## 3. Tamper-Evident Audit Chain (`packages/evidence`)

### Append-Only Enforcement

1. `odin_app` has only `SELECT, INSERT` on `audit_event` (no `UPDATE` or `DELETE` grant).
2. Trigger `trg_audit_event_immutable` (`BEFORE UPDATE OR DELETE ON audit_event`) rejects mutations for **all roles** (including the table owner `odin`), exempting only `odin_audit_maint` for tamper tests.

### Hash Chain Algorithm

For each tenant, `seq` starts at `1` and increments monotonically without gaps:

- **Genesis previous hash** (`seq = 1`): `prev_hash = "0" * 64` (64 hex zeros).
- **Subsequent events** (`seq = n > 1`): `prev_hash = hash(seq = n - 1)`.
- **Hashed fields object**:
  `{id, tenant_id, seq, actor_type, actor_id, action, target_type, target_id, outcome, trace_id, request_id, evidence_ids, payload, created_at}`
- **Canonical JSON rules** (`odin_evidence.audit.canonical_json`):
  - `sort_keys=True`
  - `separators=(",", ":")` (no whitespace)
  - `ensure_ascii=False` (UTF-8 encoded bytes)
  - Fixed UTC timestamp format: `YYYY-MM-DDTHH:MM:SS.ffffffZ`
  - UUIDs serialized as lowercase hyphenated strings.
- **Hash formula**:
  `hash = sha256((prev_hash + canonical_json(event_fields)).encode("utf-8")).hexdigest()`
- **Concurrency serialization**:
  `AuditWriter.record(...)` acquires `SELECT pg_advisory_xact_lock(hashtextextended('audit_chain:' || tenant_id, 0))` inside the transaction before reading the chain head and inserting. Concurrent writers for the same tenant serialize cleanly; different tenants do not block each other.
- **Pre-persistence redaction**:
  `AuditWriter.record(...)` passes `payload` through `odin_evidence.redaction.redact_dict(...)` before computing the hash or inserting, scrubbing Bearer tokens, JWTs, `x-forge-oauth-*` values, API keys, passwords, and configured secret patterns.
- **Verification**:
  `verify_chain(conn, tenant_id)` (exposed at `GET /v1/audit/verify`) scans `audit_event` ordered by `seq ASC`, verifying no sequence gaps, `prev_hash` linkage, and recomputed SHA-256 hash, reporting the exact first `broken_seq` on failure.

---

## 4. Retention, Deletion, and Uninstall Stance

- **Hash chain vs. deletion**: Because every `audit_event.hash` depends on `prev_hash` and `payload`, deleting or mutating historical rows breaks chain verification by design.
- **No PII/secrets in audit payloads**: Keeping raw documents out of `evidence` (excerpts + hashes only) and redacting secrets before persistence minimizes erasure pressure on `audit_event`.
- **Future GDPR / right-to-erasure design (planned)**: Use per-tenant or per-subject encryption keys (crypto-shredding) for any sensitive fields that may require erasure while keeping the structural hash chain intact, or archive-and-truncate by epoch checkpoint.
- **TODO (tenant uninstall behavior)**: Define and implement the `avi:forge:uninstalled:app` lifecycle handler (soft-disable `tenant.status = 'uninstalled'`, grace-period retention window, key/data purge workflow, and `installationId` remapping guidance for site recovery).
