# Tenant Isolation Security Model

This document describes how `odin` (ContextGuard) enforces multi-tenant isolation in the backend API and PostgreSQL, and how every guarantee is verified by automated tests.

## 1. Enforcement Layers (Defense in Depth)

1. **Cryptographic Invocation Auth (FIT Verification)** — `services/api/auth.py`
   - Every `/v1/*` endpoint requires `Authorization: Bearer <FIT>`.
   - Signatures are verified (RS256) against Atlassian's Forge JWKS (`https://forge.cdn.prod.atlassian-dev.net/.well-known/jwks.json`) with key caching and rotation handling.
   - `iss` must equal `forge/invocation-token`; `aud` and `app.id` must match the server's configured `FORGE_APP_ID` (never a value taken from the token).
   - Tokens with `icLabel` are rejected unless an Isolated Cloud JWKS URL template is explicitly configured (and `icLabel` matches `^[a-z0-9_-]{1,50}$`).
2. **Claim-Only Site Tenant Derivation** — `services/api/auth.py`, `0006_site_tenancy.py`
   - Tenant identity is derived **exclusively** from verified site FIT claims: `(cloud_id, environment)`.
   - Because Forge issues separate `installationId` values for Jira and Confluence installed on the same Atlassian site, `odin_provision_tenant(...)` (`SECURITY DEFINER`, `SET search_path = public, pg_temp`, `EXECUTE` granted only to `odin_app` and revoked from `PUBLIC`) resolves/upserts the site `tenant` by `(cloud_id, environment)` and upserts the product's row in `tenant_installation`.
   - **Cross-site installation binding protection**: if an `installation_id` already linked to site A is presented with site B's `cloud_id` (or a different environment), `odin_provision_tenant(...)` rejects the call; `services/api/auth.py` audits `auth.installation_tenant_mismatch` (`outcome = "denied"`) on the owning tenant and returns HTTP `403` with stable error code `permission_denied` without leaking the owning tenant UUID.
   - Any `tenant_id` supplied in the query string, HTTP headers (`X-Tenant-Id`, `Tenant-Id`), or JSON request body is **ignored** and **audited** (`action = "auth.spoofed_tenant_id_ignored"`, `outcome = "denied"`).
   - **TODO(verify) — Bitbucket workspace-only installs**: verify FIT claim shape (`workspaceId` vs `cloudId`) before onboarding Bitbucket Cloud connectors.
3. **Least-Privilege Database Role (`odin_app`)** — `infra/migrations/versions/0002_foundation.py`
   - The FastAPI container receives only `DATABASE_URL` connecting as `odin_app` (`NOSUPERUSER`, `NOBYPASSRLS`, `NOINHERIT`, not the owner of any table).
   - Owner credentials (`MIGRATION_DATABASE_URL`) are passed only to the one-shot `migrate` service, never to `api`.
   - `odin_app` has `SELECT, INSERT` only on `audit_event` (no `UPDATE`, no `DELETE`) and `SELECT` only on `tenant`.
4. **Forced PostgreSQL Row-Level Security (RLS)** — `0002_foundation.py`, `services/api/db.py`
   - Every table (`tenant` and all 11 tenant-owned tables) has both `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY`.
   - Every API DB session opens a transaction and executes `SELECT set_config('odin.tenant_id', :tenant_id, true)` (transaction-local) before any query.
   - Because `set_config(..., true)` is scoped to the transaction, pooled connections cannot leak tenant context across requests.
   - When `odin.tenant_id` is unset, `NULLIF(current_setting('odin.tenant_id', true), '')::uuid` evaluates to `NULL`: reads return 0 rows and writes are rejected by PostgreSQL.
5. **Secret Redaction Before Persistence & Logging** — `packages/evidence/src/odin_evidence/redaction.py`, `services/api/log.py`
   - `AuditWriter.record(...)` and `JsonFormatter` scrub Bearer tokens, JWTs, `x-forge-oauth-system` / `x-forge-oauth-user`, API keys, passwords, and configured secret patterns before writing to PostgreSQL or stdout.

## 2. Automated Verification Matrix

All DB-level tests run against the dedicated `odin_test` database on the real Docker Compose PostgreSQL 16 instance (no DB mocks). `tests/conftest.py` enforces `assert_test_database_name(...)` at startup and refuses to run if `TEST_*_DATABASE_URL` points to `odin` or any other non-test database.

| Test Group | Test File | What It Proves |
| --- | --- | --- |
| 1. Cross-tenant isolation | `tests/security/test_tenant_isolation.py::test_cross_tenant_isolation_every_table` | Seeds two tenants across all 12 tables; with tenant A set as `odin_app`, deliberately sloppy `SELECT * FROM <table>` (no `WHERE` clause) returns 0 rows of tenant B on every table. |
| 2. Fail-closed without tenant | `tests/security/test_tenant_isolation.py::test_no_tenant_set_reads_zero_and_writes_fail` | Without `odin.tenant_id` set, reads return 0 rows on all tables and `INSERT` raises a PostgreSQL RLS error. |
| 3. Forced RLS & role hygiene | `tests/security/test_tenant_isolation.py::test_rls_is_forced_and_api_role_is_least_privilege` | Queries `pg_roles` and `pg_class` to confirm `current_user = 'odin_app'`, `rolsuper = false`, `rolbypassrls = false`, not table owner, and `relrowsecurity = relforcerowsecurity = true` on every table. |
| 4. Audit chain & tamper detection | `tests/integration/test_audit_chain.py::test_audit_chain_verify_tamper_and_append_only` | Verifies 10-event chain, confirms `UPDATE`/`DELETE` rejected for `odin_app` and owner, tampers row `seq = 5` via `odin_audit_maint`, and asserts `verify_chain` reports `broken_seq = 5`. |
| 5. Concurrent audit appends | `tests/integration/test_audit_chain.py::test_concurrent_audit_appends_50_parallel_writers` | 50 parallel threads writing to one tenant produce strictly monotonic `1..50` sequences with a valid hash chain. |
| 6. Idempotent replay & conflict | `tests/integration/test_api_foundation.py::test_idempotent_replay_and_conflict` | Same `Idempotency-Key` + body replays exact response (1 Change); same key + different body returns `409 idempotency_conflict`; missing key returns `422 validation_error`. |
| 7. Secret redaction | `tests/unit/test_redaction.py`, `tests/security/test_redaction_and_auth.py::test_redaction_prevents_secrets_in_audit_event_db` | Confirms Bearer tokens, JWTs, `x-forge-oauth-*`, API keys, and passwords never appear in `audit_event.payload` or JSON logs. |
| 8. Spoofed `tenant_id` handling | `tests/security/test_redaction_and_auth.py::test_spoofed_tenant_id_ignored_and_audited` | Supplies tenant B's UUID in query, header, and body under tenant A's FIT; confirms Change is created in tenant A only, tenant B has 0 rows, and `auth.spoofed_tenant_id_ignored` (`denied`) is recorded. |
| 9. Site tenancy & installation isolation | `tests/security/test_site_tenancy.py` (8 tests) | Verifies Jira + Confluence share one site tenant; Confluence event cascades to Jira-created tenant via worker; reinstall preserves tenant & audit chain; cross-site `installation_id` rejected (`permission_denied`) and audited; forced RLS & no `DELETE` on `tenant_installation`; per-installation uninstall lifecycle; `conftest` non-test DB guard; `SECURITY DEFINER` fixed `search_path` and no `PUBLIC` execute. |
