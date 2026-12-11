"""production ops: worker_heartbeat, tenant_deletion_record, queue metrics, and tenant purge

Revision ID: 0007_production_ops
Revises: 0006_site_tenancy
Create Date: 2026-12-10
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0007_production_ops"
down_revision: str | None = "0006_site_tenancy"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # 1. Operational worker_heartbeat table (non-tenant, no customer data).
    op.execute(
        """
        CREATE TABLE worker_heartbeat (
            worker_id text PRIMARY KEY,
            last_seen_at timestamptz NOT NULL DEFAULT now(),
            status text NOT NULL DEFAULT 'running',
            details jsonb NOT NULL DEFAULT '{}'::jsonb
        );
        REVOKE ALL ON worker_heartbeat FROM PUBLIC;
        GRANT SELECT, INSERT, UPDATE ON worker_heartbeat TO odin_app;
        GRANT SELECT ON alembic_version TO odin_app;
        """
    )

    # 2. Minimal non-personal deletion record (retains hashed cloud_id, timestamps, counts;
    #    zero customer content or PII). Written ONLY by SECURITY DEFINER purge helpers.
    op.execute(
        """
        CREATE TABLE tenant_deletion_record (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL,
            cloud_id_hash text NOT NULL,
            environment text NOT NULL,
            requested_by text NOT NULL,
            reason text NOT NULL,
            status text NOT NULL DEFAULT 'completed',
            scheduled_for timestamptz,
            completed_at timestamptz,
            rows_purged jsonb NOT NULL DEFAULT '{}'::jsonb,
            created_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT ck_tenant_deletion_status CHECK (
                status IN ('scheduled', 'completed', 'cancelled')
            )
        );
        CREATE INDEX ix_tenant_deletion_tenant ON tenant_deletion_record (tenant_id, created_at DESC);
        REVOKE ALL ON tenant_deletion_record FROM PUBLIC;
        GRANT SELECT ON tenant_deletion_record TO odin_app;
        """
    )

    # 3. Allow owner-level purge inside `odin_purge_tenant_data` (transaction-local GUC
    #    `odin.purge_active = 'on'` + `current_user = 'odin'` + `TG_OP = 'DELETE'`) while
    #    keeping all runtime UPDATE/DELETE attempts blocked.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION odin_audit_event_immutable()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
            IF current_user = 'odin_audit_maint' THEN
                IF TG_OP = 'DELETE' THEN
                    RETURN OLD;
                END IF;
                RETURN NEW;
            END IF;
            IF TG_OP = 'DELETE'
               AND current_user = 'odin'
               AND current_setting('odin.purge_active', true) = 'on' THEN
                RETURN OLD;
            END IF;
            RAISE EXCEPTION 'audit_event is append-only: % denied for role %', TG_OP, current_user
                USING ERRCODE = '42501';
        END;
        $$;

        CREATE OR REPLACE FUNCTION odin_task_contract_immutable()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
            IF TG_OP = 'DELETE'
               AND current_user = 'odin'
               AND current_setting('odin.purge_active', true) = 'on' THEN
                RETURN OLD;
            END IF;
            RAISE EXCEPTION 'task_contract rows are immutable; create a new version instead'
                USING ERRCODE = '42501';
        END;
        $$;

        CREATE OR REPLACE FUNCTION odin_history_immutable()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
            IF TG_OP = 'DELETE'
               AND current_user = 'odin'
               AND current_setting('odin.purge_active', true) = 'on' THEN
                RETURN OLD;
            END IF;
            RAISE EXCEPTION '% is insert-only; % denied', TG_TABLE_NAME, TG_OP
                USING ERRCODE = '42501';
        END;
        $$;

        CREATE OR REPLACE FUNCTION odin_decision_core_immutable()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                IF current_user = 'odin'
                   AND current_setting('odin.purge_active', true) = 'on' THEN
                    RETURN OLD;
                END IF;
                RAISE EXCEPTION 'decision rows cannot be deleted' USING ERRCODE = '42501';
            END IF;
            IF NEW.verdict IS DISTINCT FROM OLD.verdict
               OR NEW.rationale IS DISTINCT FROM OLD.rationale
               OR NEW.decided_by IS DISTINCT FROM OLD.decided_by
               OR NEW.decided_at IS DISTINCT FROM OLD.decided_at
               OR NEW.version IS DISTINCT FROM OLD.version
               OR NEW.change_id IS DISTINCT FROM OLD.change_id
               OR NEW.supersedes_id IS DISTINCT FROM OLD.supersedes_id THEN
                RAISE EXCEPTION 'decision core fields are immutable; create a new version instead'
                    USING ERRCODE = '42501';
            END IF;
            RETURN NEW;
        END;
        $$;
        """
    )

    # 4. Narrow SECURITY DEFINER aggregate queue metrics (counts only, zero tenant data).
    op.execute(
        """
        CREATE OR REPLACE FUNCTION odin_queue_metrics()
        RETURNS TABLE (status text, job_count bigint)
        LANGUAGE sql
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
            SELECT status, COUNT(*)::bigint AS job_count
            FROM job_queue
            GROUP BY status;
        $$;
        REVOKE ALL ON FUNCTION odin_queue_metrics() FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION odin_queue_metrics() TO odin_app;
        """
    )

    # 5. Tenant-scoped data purge (SECURITY DEFINER, fixed search_path, tenant-context checked).
    # Deletes ALL customer/operational rows for p_tenant_id (including audit_event payloads and
    # chain rows), records one minimal non-personal `tenant_deletion_record` (hashed cloud_id +
    # counts), marks installations uninstalled and tenant status = 'uninstalled' with site_url=NULL.
    # Never touches any other tenant's rows or audit chain.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION odin_purge_tenant_data(
            p_tenant_id uuid,
            p_requested_by text,
            p_reason text
        ) RETURNS jsonb
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        DECLARE
            v_ctx_tenant_id uuid;
            v_cloud_id text;
            v_env text;
            v_cloud_hash text;
            v_counts jsonb := '{}'::jsonb;
            v_n integer;
            v_tbl text;
            v_tables text[] := ARRAY[
                'reassessment_task',
                'decision_validity',
                'condition_evaluation',
                'decision_condition',
                'readiness_assessment',
                'release_condition',
                'approval_request',
                'release',
                'decision',
                'finding',
                'source_observation',
                'policy_decision',
                'lease',
                'fencing_counter',
                'agent_credential',
                'agent_execution',
                'task_contract',
                'agent_capability',
                'agent',
                'job_queue',
                'event_inbox',
                'connector_health',
                'change_evidence',
                'run_provenance',
                'assessment',
                'task',
                'evidence',
                'change',
                'idempotency_key',
                'repository',
                'project',
                'app_user',
                'audit_event'
            ];
        BEGIN
            v_ctx_tenant_id := NULLIF(current_setting('odin.tenant_id', true), '')::uuid;
            IF v_ctx_tenant_id IS NULL OR v_ctx_tenant_id <> p_tenant_id THEN
                RAISE EXCEPTION 'tenant context mismatch for purge'
                    USING ERRCODE = '42501';
            END IF;

            SELECT cloud_id, environment
            INTO v_cloud_id, v_env
            FROM tenant
            WHERE id = p_tenant_id;

            IF NOT FOUND THEN
                RAISE EXCEPTION 'tenant % not found', p_tenant_id USING ERRCODE = 'P0002';
            END IF;

            PERFORM set_config('odin.purge_active', 'on', true);

            FOREACH v_tbl IN ARRAY v_tables LOOP
                EXECUTE format('DELETE FROM %I WHERE tenant_id = $1', v_tbl) USING p_tenant_id;
                GET DIAGNOSTICS v_n = ROW_COUNT;
                v_counts := v_counts || jsonb_build_object(v_tbl, v_n);
            END LOOP;

            UPDATE tenant_installation
            SET status = 'uninstalled',
                uninstalled_at = COALESCE(uninstalled_at, now()),
                api_base_url = NULL,
                updated_at = now()
            WHERE tenant_id = p_tenant_id;

            UPDATE tenant
            SET status = 'uninstalled',
                site_url = NULL,
                updated_at = now()
            WHERE id = p_tenant_id;

            v_cloud_hash := encode(sha256(convert_to(v_cloud_id, 'UTF8')), 'hex');

            INSERT INTO tenant_deletion_record (
                tenant_id, cloud_id_hash, environment, requested_by, reason,
                status, completed_at, rows_purged
            ) VALUES (
                p_tenant_id, v_cloud_hash, v_env, p_requested_by, p_reason,
                'completed', now(), v_counts
            );

            RETURN jsonb_build_object(
                'tenant_id', p_tenant_id::text,
                'cloud_id_hash', v_cloud_hash,
                'environment', v_env,
                'status', 'completed',
                'rows_purged', v_counts
            );
        END;
        $$;
        REVOKE ALL ON FUNCTION odin_purge_tenant_data(uuid, text, text) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION odin_purge_tenant_data(uuid, text, text) TO odin_app;
        """
    )


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS odin_purge_tenant_data(uuid, text, text);")
    op.execute("DROP FUNCTION IF EXISTS odin_queue_metrics();")
    op.execute("DROP TABLE IF EXISTS tenant_deletion_record CASCADE;")
    op.execute("DROP TABLE IF EXISTS worker_heartbeat CASCADE;")
