# ContextGuard (`odin`) Foundation Data Model

*Migrations: `0002_foundation` through `0011_outcomes_risk` (PostgreSQL 16 + `pgvector`).*

## 1. Tenancy & Core Entities

A **tenant** corresponds to one Atlassian site in a Forge environment, keyed uniquely by verified Forge Invocation Token (FIT) claims: `(cloud_id, environment)` (updated from per-installation tenancy in `0006_site_tenancy`). Because Forge assigns **distinct `installationId` values per product** (e.g., Jira vs. Confluence installed on the same `odin-labs.atlassian.net` site), each product installation is stored in `tenant_installation` linked to the shared site `tenant`. Every table uses an internal UUID primary key (`gen_random_uuid()`); external Atlassian identifiers (`cloud_id`, `installation_id`, Jira issue keys, account IDs, etc.) are always stored in separate columns.

> **TODO(verify) — Bitbucket workspace-only installs**: Jira and Confluence share `context.cloudId` per site, whereas Bitbucket Cloud apps are installed per workspace (`context.workspaceId`). Before adding Bitbucket connectors, verify the exact FIT claim shape for Bitbucket-only installs (whether `cloudId` is absent or distinct from Jira/Confluence) and how workspace tenants map into `tenant` / `tenant_installation`.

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
| `tenant` *(0002/0006)* | Atlassian site identity (`cloud_id`, `site_url`, `environment`, `status`: `active`/`pending_deletion`/`uninstalled`). | `UNIQUE (cloud_id, environment)` |
| `tenant_installation` *(0006)* | Per-product Forge installation mapping (`tenant_id`, `installation_id`, `product`: `jira`/`confluence`/`unknown`, `api_base_url`, `status`: `active`/`uninstalled`, `uninstalled_at`). Forced RLS; no `DELETE` for `odin_app`. | `UNIQUE (installation_id)`, `IX (tenant_id, status)` |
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
| `agent` *(0004)* | Registered agent identity (`name`, `owner`, `provider`, `model`, `status`, `trust_state = 'unrated'` only). | `IX (tenant_id, status)`, `IX (tenant_id, name)` |
| `agent_capability` *(0004)* | Versioned agent capability descriptors. | `UNIQUE (tenant_id, agent_id, version)` |
| `task_contract` *(0004)* | Immutable, versioned task contract (`contract_key`, `version`, `allowed_paths`, `prohibited_paths`, `allowed_tools`, budgets, `expires_at`, `amended_by`). Insert-only (`trg_task_contract_immutable`, no `UPDATE` grant). | `UNIQUE (tenant_id, contract_key, version)`, `IX (tenant_id, change_id)` |
| `agent_execution` *(0004)* | Scoped execution run (`agent_id`, `change_id`, `contract_id`, `status`, `tool_calls_used`, `last_heartbeat_at`). | `IX (tenant_id, change_id, status)`, `IX (tenant_id, status, last_heartbeat_at)` |
| `agent_credential` *(0004)* | Short-lived execution credential (`token_hash` SHA-256 only, never raw token; `expires_at`, `revoked_at`). No `DELETE` grant. | `UNIQUE (token_hash)`, `IX (tenant_id, execution_id)` |
| `fencing_counter` *(0004)* | Per-`(tenant_id, repo)` strictly monotonic `bigint` fencing counter. | `PK (tenant_id, repo)` |
| `lease` *(0004)* | Exclusive resource lease (`repo`, canonical `resource_path`, `owner_execution_id`, `status`: `active`/`released`/`expired`/`revoked_frozen`, `fencing_token`, `expires_at`). No `DELETE` grant. | `IX (tenant_id, repo, status, expires_at)`, `IX (tenant_id, change_id)` |
| `policy_decision` *(0004)* | Insert-only log of policy allow/deny decisions (`execution_id`, `tool`, `target`, `decision`, `code`, `rule_id`, `trace_id`). No `UPDATE`/`DELETE` grant. | `IX (tenant_id, execution_id, created_at DESC)`, `IX (tenant_id, change_id, created_at DESC)` |
| `approval_request` *(0004/0005)* | Human approval gate for protected paths, release approvals, rollback exceptions, and decision conditions (`approval_type`, `execution_id`, `release_id`, `decision_id`, `status`, `decided_by`). | `IX (tenant_id, execution_id, resource_path, status)`, `IX (tenant_id, release_id, status)`, `IX (tenant_id, decision_id, status)` |
| `finding` *(0005)* | Minimal finding record (`change_id`, `severity`, `status`, `source`, `evidence_ids[]`) evaluated by `no_open_findings`. | `IX (tenant_id, change_id, status, severity)` |
| `source_observation` *(0005)* | Append-only structured observations from refreshes, verified event changelogs, and manual attestations (`obs_key`, `observed_value`, `source_origin`, `observed_at`, `expires_at`). Insert-only. | `IX (tenant_id, source_type, source_external_id, obs_key, observed_at DESC)` |
| `decision` *(0005)* | Versioned human verdict (`go`/`hold`/`risk_accepted`, `rationale`, `decided_by`, `version`, `supersedes_id`, `status`). Core fields immutable via `trg_decision_core_immutable`. | `UNIQUE (tenant_id, change_id, version)`, `IX (tenant_id, change_id, status, version DESC)` |
| `decision_condition` *(0005)* | Insert-only condition definitions bound to a decision (`key`, `type`, `params`, `required`, `baseline`). | `UNIQUE (tenant_id, decision_id, key)` |
| `condition_evaluation` *(0005)* | Append-only tri-state (`satisfied`/`violated`/`unknown`) evaluation history with `observed`, `evidence_ids[]`, `source_version`, `trigger_source`. Insert-only. | `IX (tenant_id, condition_id, evaluated_at DESC)` |
| `decision_validity` *(0005)* | Append-only decision validity transitions (`valid`/`potentially_stale`/`invalid`/`unknown`, `previous_validity`, structured `explanation`). Insert-only. | `IX (tenant_id, decision_id, computed_at DESC)` |
| `reassessment_task` *(0005)* | Deduplicated human reassessment task opened when validity becomes `potentially_stale` or `invalid` (`status`: `open`/`done`/`dismissed`). | `IX (tenant_id, decision_id, status)` |
| `release` & `release_condition` *(0005)* | Release grouping (`change_id`, `version_label`, `rollback_analysis`) and required release conditions. | `IX (tenant_id, change_id)`, `UNIQUE (tenant_id, release_id, key)` |
| `readiness_assessment` *(0005)* | Append-only multi-dimensional readiness snapshots (`dimensions`, `policy_version`, `explanation`). Insert-only. | `IX (tenant_id, release_id, computed_at DESC)` |
| `ingest_token` *(0008)* | Scoped repository ingest credentials (`token_hash` SHA-256 only, `scope = 'graph:write'`, `expires_at`, `revoked_at`). Forced RLS; no `DELETE` for `odin_app`. | `UNIQUE (token_hash)`, `IX (tenant_id, repository_id)` |
| `graph_snapshot`, `graph_node`, `graph_edge`, `architecture_declaration` *(0008)* | Immutable structural dependency graph snapshots (identifiers, paths, line numbers, edge resolutions, declared architecture — zero source code). Forced RLS; insert-only triggers. | `UNIQUE (tenant_id, repository_id, commit_sha)`, `IX (tenant_id, snapshot_id, src_key/dst_key)` |
| `change_impact` *(0008)* | Append-only blast radius, hidden dependencies, and rule-violation impact summaries linked to a `change`. Forced RLS; insert-only. | `IX (tenant_id, change_id, computed_at DESC)` |
| `intent_snapshot` *(0009)* | Versioned requirements snapshots parsed from normalized Jira evidence (`version`, `goal`, `non_goals`, `constraints`, `requirements`, `criteria_diff`, `status`: `draft`/`confirmed`/`needs_reconfirmation`). Core content immutable via `trg_intent_snapshot_core_immutable`; forced RLS; no `DELETE` for `odin_app`. | `UNIQUE (tenant_id, change_id, version)`, `IX (tenant_id, change_id, version DESC)` |
| `clarification_question` *(0009)* | Deterministic ambiguity findings with exact passage, `[span_start, span_end)`, rule ID, question, placeholder suggestion, and human resolution (`open`/`clarified`/`dismissed`). Forced RLS; no `DELETE` for `odin_app`. | `UNIQUE (tenant_id, snapshot_id, req_id, rule_id, span_start, span_end)`, `IX (tenant_id, change_id, status)` |
| `requirement_trace_link` *(0009)* | Inferred or human-confirmed traceability links between a requirement ID (`<ISSUE>#AC<n>`) and a code/test symbol (`status`: `inferred`/`confirmed`). Forced RLS; no `DELETE` for `odin_app`. | `UNIQUE (tenant_id, change_id, req_id, target_type, target_key)`, `IX (tenant_id, change_id, req_id)` |
| `release_prediction`, `release_outcome` *(0011)* | Immutable heuristic release risk predictions (`risk_band`, `feature_snapshot`, `contributing_factors`, `is_seeded`) and human-verified release outcomes (`reported`/`verified`/`superseded`). Forced RLS; no `DELETE` for `odin_app`. | `IX (tenant_id, release_id, created_at/occurred_at DESC)` |
| `risk_item` *(0011)* | Normalized, fingerprint-deduplicated risk radar items with separate severity, likelihood band, evidence confidence, freshness, and expiring human acceptance. Forced RLS; no `DELETE` for `odin_app`. | `UNIQUE (tenant_id, change_id, fingerprint)`, `IX (tenant_id, component, status)` |
| `lesson_candidate`, `memory_record` *(0011)* | Deterministic lesson candidates generated from verified outcomes and human-approved memory records with supersession and provenance. Forced RLS; no `DELETE` for `odin_app`. | `IX (tenant_id, component, rule_id, status)` |
| `review_priority_feedback` *(0011)* | Reviewer overrides (`not_relevant`) and usefulness feedback on change-set review priority areas. Forced RLS; no `DELETE` for `odin_app`. | `IX (tenant_id, change_id, area_key)` |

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
| `odin_app` (runtime) | `LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS`. `SELECT` on `tenant`; `SELECT, INSERT, UPDATE` on mutable tenant tables (including `tenant_installation`, no `DELETE`); `SELECT, INSERT` only on `audit_event`; `EXECUTE` on `odin_provision_tenant(...)` and `odin_mark_installation_uninstalled(...)` (both `SECURITY DEFINER`, `SET search_path = public, pg_temp`, `REVOKE ALL FROM PUBLIC`). | Exclusively used by `services/api`, `worker`, and `mcp` (`DATABASE_URL`). |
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
- **Per-installation uninstall lifecycle (`0006_site_tenancy`)**:
  - Uninstalling one product (e.g., Confluence) calls `odin_mark_installation_uninstalled(tenant_id, installation_id)` to mark **only** that `tenant_installation` row as `status = 'uninstalled'` (`uninstalled_at = now()`). The site `tenant` remains `status = 'active'` as long as at least one other product installation is active.
  - Only when **zero** `active` rows remain in `tenant_installation` for that site does `odin_mark_installation_uninstalled` transition `tenant.status` to `'pending_deletion'`.
  - A subsequent reinstall (new `installation_id`, same `cloud_id` + `environment`) resolves to the same site `tenant`, reactivates `tenant.status = 'active'`, inserts the new `tenant_installation` row, and preserves the existing per-tenant audit chain without gaps.
- **TODO (full uninstall & deletion flow)**: Wire the `avi:forge:uninstalled:app` lifecycle handler into `odin_mark_installation_uninstalled(...)` and implement the grace-period retention window and purge/crypto-shred workflow for `tenant.status = 'pending_deletion'` during the Marketplace-readiness pass.
