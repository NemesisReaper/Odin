# Free-Tier Deployment Guide: Render Free Web Service + Neon Free Postgres

This guide deploys ContextGuard (`odin`) at \$0/month using **one** Render free Docker web service (`PROCESS_ROLE=all`) and **one** Neon free PostgreSQL 16 + `pgvector` database.

> **Honest Limits (Verified against official Render & Neon docs)**
> - **Render Free Web Service**: 512 MB RAM, 0.1 CPU, no persistent disk, no free background worker; spins down after ~15 minutes of inactivity (~50–60s cold start on next request); ~750 free instance-hours/month.
> - **Neon Free Postgres**: Auto-suspends (scales to zero) after 5 minutes of inactivity (cannot be disabled on free tier); ~100 compute-hours/project/month; TLS (`sslmode=require`) required; short point-in-time restore window.
> - **Forge Timeouts**: Forge Remote events expect a `2xx` within **5 seconds**; Forge UI panel calls time out at **25 seconds**. If Neon/Render is cold when a webhook arrives, `/v1/events/forge` returns `503` quickly so Forge redelivers idempotently.

---

## 1. Neon Free PostgreSQL Setup

1. Create a Neon project (PostgreSQL 16, region closest to your Render service).
2. Copy the **DIRECT** (non-pooled, **no `-pooler`** in hostname) owner connection string (`sslmode=require`).
   - Why direct? Advisory locks (`pg_advisory_xact_lock`), `SERIALIZABLE` lease retries, and transaction-local `set_config('odin.tenant_id', ..., true)` behave predictably without PgBouncer transaction pooling.
3. **Create `odin_app` via SQL (NEVER via the Neon Console!)**:
   - Roles created in the Neon Console/CLI/API automatically inherit `neon_superuser` (which includes `BYPASSRLS` and would silently defeat multi-tenant RLS!).
   - Run the SQL bootstrap from your laptop:
     ```bash
     psql "$NEON_OWNER_DIRECT_URL" \
       -v odin_app_password="'<STRONG_32_CHAR_PASSWORD>'" \
       -f scripts/bootstrap_neon.sql
     ```
4. **Run Alembic migrations from your laptop** (using the managed owner role over TLS):
   ```bash
   MIGRATION_DATABASE_URL="postgresql+psycopg://<NEON_OWNER>:<PW>@<HOST>/<DB>?sslmode=require" \
     ODIN_CREATE_MAINT_ROLE=false \
     uv run alembic -c infra/migrations/alembic.ini upgrade head
   ```
5. **Verify role privileges** (fails if `odin_app` has `BYPASSRLS`, superuser, transitive privileged membership, or owns any table):
   ```bash
   psql "$NEON_OWNER_DIRECT_URL" -v ON_ERROR_STOP=1 -f scripts/check_roles.sql
   ```

---

## 2. Render Free Web Service Setup

1. Connect the `odin` GitHub repository in Render.
2. Either use the committed Blueprint (`render.yaml`) or create a **Web Service** manually:
   - **Runtime**: Docker (`./infra/docker/api.Dockerfile`, context `.`)
   - **Plan**: Free
   - **Health Check Path**: `/health` (DB-free `GET`/`HEAD` returning `{"status":"ok"}`)
3. Configure environment variables in the Render Dashboard (secrets are never in `render.yaml`):
   - `ODIN_ENV=production`
   - `PROCESS_ROLE=all`
   - `SWEEP_INTERVAL_SECONDS=900` *(set `10` temporarily during live demos)*
   - `DATABASE_URL=postgresql+psycopg://odin_app:<STRONG_PW>@<NEON_DIRECT_HOST>/<DB>?sslmode=require`
   - `FORGE_APP_ID=ari:cloud:ecosystem::app/b83d664b-4008-4822-ad67-b1c690ba1fec`
   - `PUBLIC_BASE_URL=https://<your-service>.onrender.com`
   - `METRICS_TOKEN=<RANDOM_32_CHAR_TOKEN>`
   - `TRUSTED_PROXY_CIDRS=<RENDER_PROXY_CIDRS>` *(leave empty if you only want peer IP; authenticated Forge traffic is keyed by tenant+principal, never IP)*
4. **How Render forwards client IPs**: Render routes traffic through Cloudflare + Render edge load balancers and populates `X-Forwarded-For` (with the real client IP first). `services/api/security.py` ONLY trusts `X-Forwarded-For` when the direct socket peer is in `TRUSTED_PROXY_CIDRS`, so untrusted client-spoofed headers cannot bypass per-IP rate limits.

---

## 3. Keep-Alive Monitoring (Keeping Render Warm Without Waking Neon)

- **UptimeRobot (Free)**:
  - Create an HTTP(S) or Keyword monitor on `https://<your-service>.onrender.com/health` every **5 minutes** with email alerts.
  - Because `/health` issues **zero database queries**, zero audit writes, and zero metrics writes, pinging `/health` keeps Render warm while letting **Neon scale to zero** after 5 minutes of real inactivity!
  - **NEVER** monitor `/ready` with an external pinger — `/ready` queries PostgreSQL and would burn Neon's 100 compute-hours/month.
- **Backup monitor (cron-job.org)**: Optional secondary 5-minute `HEAD https://<your-service>.onrender.com/health` job.

---

## 4. Cold-Start Latency & Neon Compute-Hours Check

1. Leave the service idle for **10 minutes** (so Neon suspends while Render stays warm via `/health`).
2. Edit a Confluence page or open `KAN-1` in Jira.
3. Inspect Render logs for `duration_ms` on `/v1/events/forge` and `/v1/whoami`:
   - If Neon wakes in < 1–2s, the request succeeds immediately.
   - If Render itself was cold (502/503/504), the Jira panel automatically displays **"Backend is waking up (free hosting)"** and retries every 5s for up to 2 minutes.
4. Watch Neon compute-hours in the **Neon Console -> Usage** tab (stay well below 100 CU-hours/month by keeping `SWEEP_INTERVAL_SECONDS=900` in normal operation).

---

## 5. Backups Under FORCED RLS

- `.github/workflows/nightly-backup.yml` runs nightly encrypted `pg_dump` using `NEON_BACKUP_DIRECT_URL` (GitHub secret) and verifies restore + per-table row counts against a scratch Postgres 16 container.
- **Backup role strategy**: Because every tenant table uses `FORCE ROW LEVEL SECURITY`, dumping as `odin_app` would silently capture **0 rows**. Use a dedicated Neon Console-created role (e.g. `odin_backup`, which inherits `neon_superuser`/`BYPASSRLS` on Neon) or `neondb_owner` stored ONLY in GitHub Secrets (`NEON_BACKUP_DIRECT_URL`) — **never** store `odin_app` runtime credentials in CI.
  - *Blast radius*: `odin_backup` has read/bypass-RLS access over the Neon DB; restrict its credentials strictly to the encrypted backup GitHub Actions environment and rotate quarterly.

---

## 6. Verification Commands & Upgrade Path

```bash
# Smoke-test the live free-tier Render deployment
make smoke-prod PUBLIC_URL=https://<your-service>.onrender.com

# Upgrade path when traffic grows:
# 1. Render Starter ($7/mo): eliminates 15-min spin-down & increases RAM/CPU.
# 2. Neon Launch/Scale: disables 5-min auto-suspend & expands PITR restore window.
# 3. Separate worker (`PROCESS_ROLE=api` + `PROCESS_ROLE=worker`) or `compose.prod.yaml` on a VM.
```
