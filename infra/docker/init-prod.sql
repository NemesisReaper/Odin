-- Fresh production PostgreSQL bootstrap script.
-- Mounted into /docker-entrypoint-initdb.d/ in compose.prod.yaml.
-- Creates the pgvector extension only; roles and least-privilege grants are created
-- by Alembic migrations (`0002_foundation`..head) run as the owner (`odin`).
-- NOTE: `odin_audit_maint` is a test-only role and MUST NOT exist in production
-- (see `ODIN_CREATE_MAINT_ROLE=false` in `.env.production.example`).

CREATE EXTENSION IF NOT EXISTS vector;
