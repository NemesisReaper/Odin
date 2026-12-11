# Production Readiness Checklist — ContextGuard (`odin`)

Automated via `make prod-check` (`scripts/prod_check.py`). Every item must be green before registering a production `REMOTE_BASE_URL` or deploying to Forge `production`.

| # | Check | How It Is Verified |
| --- | --- | --- |
| 1 | **No dev credentials** | `validate_production_settings()` rejects `change-me-locally`, `odin:odin`, short passwords (<12 chars), and missing `METRICS_TOKEN` / `FORGE_APP_ID`. |
| 2 | **Migrations current** | `alembic_version.version_num == 0007_production_ops` (verified by `/ready` and `prod_check.py`). |
| 3 | **Forced RLS on all tenant tables** | `pg_class` asserts `relrowsecurity = true` and `relforcerowsecurity = true` on `tenant` and every tenant-owned table. |
| 4 | **Least-privilege DB role** | Runtime role is `odin_app` with `rolsuper = false`, `rolbypassrls = false`, owns zero tables; test-only `odin_audit_maint` does not exist in production. |
| 5 | **Every `SECURITY DEFINER` function hardened** | Catalog-wide query over `pg_proc` (`prosecdef = true` in `public`) asserts fixed `search_path = public, pg_temp` and `has_function_privilege('public', oid, 'EXECUTE') = false`. |
| 6 | **No host-published ports except 80/443** | Inspects `compose.prod.yaml` to assert ONLY `caddy` declares `ports:` (80 and 443); `db`, `api`, `worker`, `mcp` publish zero host ports. |
| 7 | **TLS valid & HTTPS enforced** | `PUBLIC_BASE_URL` must use `https://` and must not reference `localhost` or `trycloudflare.com`; live check verifies TLS handshake and `/health`. |
| 8 | **Backups tested** | `scripts/backup.sh` + `scripts/restore_test.sh` run cleanly into a scratch DB with per-tenant `verify_chain` passing. |
| 9 | **Rate limits enabled** | `RATE_LIMIT_ENABLED=true` with per-IP, per-tenant, mutation, refresh, and MCP limits active (stable `429 rate_limited`). |
| 10 | **`/ready` green** | `GET /ready` returns `200` with `db`, `migrations`, `worker_heartbeat`, and `audit_verify` all `ok: true`. |
| 11 | **Audit chain verifies** | `verify_chain` returns `ok=True` for every active tenant. |
| 12 | **Dev tunnel not in use** | `PUBLIC_BASE_URL` and `compose.prod.yaml` contain zero `trycloudflare.com` or `cloudflared` references. |
