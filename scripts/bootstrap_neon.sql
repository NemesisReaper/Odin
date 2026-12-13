-- Neon (managed Postgres) bootstrap SQL for ContextGuard (odin).
-- Run this ONCE as the Neon default managed owner role (e.g. `neondb_owner`)
-- over the DIRECT (non-pooled) TLS connection (`sslmode=require`).
--
-- IMPORTANT: NEVER create `odin_app` in the Neon Console/CLI/API — Neon Console
-- roles automatically inherit `neon_superuser` (which grants BYPASSRLS and breaks
-- multi-tenant Row-Level Security!). Always create `odin_app` via raw SQL below.
--
-- Usage:
--   psql "$NEON_OWNER_DIRECT_URL" \
--     -v odin_app_password="'<STRONG_32_CHAR_PASSWORD>'" \
--     -f scripts/bootstrap_neon.sql

CREATE EXTENSION IF NOT EXISTS vector;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'odin_app') THEN
        EXECUTE format(
            'CREATE ROLE odin_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS PASSWORD %L',
            :odin_app_password
        );
    ELSE
        ALTER ROLE odin_app
            LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
    END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO odin_app;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
REVOKE CREATE ON SCHEMA public FROM odin_app;
