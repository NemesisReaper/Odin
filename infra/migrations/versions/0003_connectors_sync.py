"""connectors & sync: freshness columns, event_inbox, job_queue, connector_health

Revision ID: 0003_connectors_sync
Revises: 0002_foundation
Create Date: 2026-12-09
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0003_connectors_sync"
down_revision: str | None = "0002_foundation"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NEW_TENANT_TABLES = (
    "event_inbox",
    "job_queue",
    "connector_health",
)


def upgrade() -> None:
    # 1. Sync status enum.
    op.execute(
        """
        CREATE TYPE sync_status_enum AS ENUM (
            'fresh',
            'stale',
            'unknown',
            'error'
        );
        """
    )

    # 2. Freshness columns on change and evidence.
    op.execute(
        """
        ALTER TABLE change
            ADD COLUMN last_verified_at timestamptz,
            ADD COLUMN source_version text,
            ADD COLUMN sync_status sync_status_enum NOT NULL DEFAULT 'unknown',
            ADD COLUMN stale_reason text,
            ADD COLUMN stale_since timestamptz;
        CREATE INDEX ix_change_tenant_sync_status ON change (tenant_id, sync_status);
        """
    )

    op.execute(
        """
        ALTER TABLE evidence
            ADD COLUMN last_verified_at timestamptz,
            ADD COLUMN sync_status sync_status_enum NOT NULL DEFAULT 'fresh',
            ADD COLUMN stale_reason text,
            ADD COLUMN stale_since timestamptz;
        CREATE INDEX ix_evidence_tenant_sync_status ON evidence (tenant_id, sync_status);
        """
    )

    # 3. event_inbox (idempotent on (tenant_id, dedupe_key); metadata only, never tokens/full bodies).
    op.execute(
        """
        CREATE TABLE event_inbox (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            dedupe_key text NOT NULL,
            event_type text NOT NULL,
            source_type text NOT NULL,
            source_external_id text NOT NULL,
            received_at timestamptz NOT NULL DEFAULT now(),
            status text NOT NULL DEFAULT 'pending',
            attempts integer NOT NULL DEFAULT 0,
            last_error text,
            payload_ref jsonb NOT NULL DEFAULT '{}'::jsonb,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT uq_event_inbox_dedupe UNIQUE (tenant_id, dedupe_key)
        );
        CREATE INDEX ix_event_inbox_tenant_status ON event_inbox (tenant_id, status, received_at);
        CREATE INDEX ix_event_inbox_tenant_source
            ON event_inbox (tenant_id, source_type, source_external_id);
        """
    )

    # 4. Postgres-backed job queue (SELECT ... FOR UPDATE SKIP LOCKED; no Redis).
    op.execute(
        """
        CREATE TABLE job_queue (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            job_type text NOT NULL,
            status text NOT NULL DEFAULT 'queued',
            payload jsonb NOT NULL DEFAULT '{}'::jsonb,
            attempts integer NOT NULL DEFAULT 0,
            max_attempts integer NOT NULL DEFAULT 5,
            run_after timestamptz NOT NULL DEFAULT now(),
            locked_at timestamptz,
            locked_by text,
            last_error text,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX ix_job_queue_due ON job_queue (status, run_after, created_at);
        CREATE INDEX ix_job_queue_tenant_status ON job_queue (tenant_id, status, run_after);
        """
    )

    # 5. Per-tenant, per-source connector health.
    op.execute(
        """
        CREATE TABLE connector_health (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            source_type text NOT NULL,
            last_event_received_at timestamptz,
            last_successful_refresh_at timestamptz,
            last_error text,
            last_error_at timestamptz,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT uq_connector_health_tenant_source UNIQUE (tenant_id, source_type)
        );
        """
    )

    # 6. Enable & force RLS on all new tenant tables.
    for table in NEW_TENANT_TABLES:
        op.execute(
            f"""
            ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;
            ALTER TABLE {table} FORCE ROW LEVEL SECURITY;
            CREATE POLICY {table}_tenant_isolation ON {table}
                USING (tenant_id = NULLIF(current_setting('odin.tenant_id', true), '')::uuid)
                WITH CHECK (tenant_id = NULLIF(current_setting('odin.tenant_id', true), '')::uuid);
            """
        )

    # 7. Narrow SECURITY DEFINER worker helpers (fixed search_path, minimal return columns).
    op.execute(
        """
        CREATE OR REPLACE FUNCTION odin_claim_next_job(p_worker_id text)
        RETURNS TABLE (
            job_id uuid,
            tenant_id uuid,
            job_type text,
            payload jsonb,
            attempts integer,
            max_attempts integer
        )
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        BEGIN
            RETURN QUERY
            WITH next_job AS (
                SELECT jq.id
                FROM job_queue jq
                WHERE jq.status = 'queued' AND jq.run_after <= now()
                ORDER BY jq.run_after ASC, jq.created_at ASC
                FOR UPDATE SKIP LOCKED
                LIMIT 1
            )
            UPDATE job_queue jq
            SET status = 'running',
                locked_at = now(),
                locked_by = p_worker_id,
                attempts = jq.attempts + 1,
                updated_at = now()
            FROM next_job
            WHERE jq.id = next_job.id
            RETURNING jq.id, jq.tenant_id, jq.job_type, jq.payload, jq.attempts, jq.max_attempts;
        END;
        $$;

        CREATE OR REPLACE FUNCTION odin_list_active_tenants()
        RETURNS TABLE (tenant_id uuid)
        LANGUAGE sql
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
            SELECT t.id FROM tenant t WHERE t.status = 'active';
        $$;
        """
    )

    # 8. Least-privilege grants to odin_app.
    op.execute(
        f"REVOKE ALL ON {', '.join(NEW_TENANT_TABLES)} FROM PUBLIC;"
    )
    op.execute(
        f"GRANT SELECT, INSERT, UPDATE ON {', '.join(NEW_TENANT_TABLES)} TO odin_app;"
    )
    op.execute("REVOKE ALL ON FUNCTION odin_claim_next_job(text) FROM PUBLIC;")
    op.execute("GRANT EXECUTE ON FUNCTION odin_claim_next_job(text) TO odin_app;")
    op.execute("REVOKE ALL ON FUNCTION odin_list_active_tenants() FROM PUBLIC;")
    op.execute("GRANT EXECUTE ON FUNCTION odin_list_active_tenants() TO odin_app;")


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS odin_list_active_tenants();")
    op.execute("DROP FUNCTION IF EXISTS odin_claim_next_job(text);")
    for table in reversed(NEW_TENANT_TABLES):
        op.execute(f"DROP TABLE IF EXISTS {table} CASCADE;")
    op.execute(
        """
        ALTER TABLE evidence
            DROP COLUMN IF EXISTS stale_since,
            DROP COLUMN IF EXISTS stale_reason,
            DROP COLUMN IF EXISTS sync_status,
            DROP COLUMN IF EXISTS last_verified_at;
        """
    )
    op.execute(
        """
        ALTER TABLE change
            DROP COLUMN IF EXISTS stale_since,
            DROP COLUMN IF EXISTS stale_reason,
            DROP COLUMN IF EXISTS sync_status,
            DROP COLUMN IF EXISTS source_version,
            DROP COLUMN IF EXISTS last_verified_at;
        """
    )
    op.execute("DROP TYPE IF EXISTS sync_status_enum;")
