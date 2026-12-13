"""Requirements, ambiguity clarifications, and traceability schema (Step 7).

Revision ID: 0009_requirements_traceability
Revises: 0008_dependency_graph
Create Date: 2026-12-13 16:40:00
"""

from alembic import op

revision = "0009_requirements_traceability"
down_revision = "0008_dependency_graph"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 1. Insert-only versioned intent snapshots (core content immutable; status transitions allowed).
    op.execute(
        """
        CREATE TABLE intent_snapshot (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            change_id uuid NOT NULL REFERENCES change(id),
            version integer NOT NULL CHECK (version >= 1),
            source_evidence_id uuid REFERENCES evidence(id),
            source_version text,
            normalized_text_hash text NOT NULL,
            goal text,
            non_goals jsonb NOT NULL DEFAULT '[]'::jsonb,
            constraints jsonb NOT NULL DEFAULT '[]'::jsonb,
            requirements jsonb NOT NULL DEFAULT '[]'::jsonb,
            criteria_diff jsonb NOT NULL DEFAULT '{}'::jsonb,
            status text NOT NULL DEFAULT 'draft'
                CHECK (status IN ('draft', 'confirmed', 'needs_reconfirmation')),
            confirmed_by text,
            confirmed_at timestamptz,
            created_by text NOT NULL,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            UNIQUE (tenant_id, change_id, version)
        );
        CREATE INDEX idx_intent_snapshot_tenant_change
            ON intent_snapshot (tenant_id, change_id, version DESC);
        """
    )

    # 2. Ambiguity clarification questions linked to an intent snapshot.
    op.execute(
        """
        CREATE TABLE clarification_question (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            snapshot_id uuid NOT NULL REFERENCES intent_snapshot(id),
            change_id uuid NOT NULL REFERENCES change(id),
            req_id text NOT NULL,
            rule_id text NOT NULL,
            severity text NOT NULL CHECK (severity IN ('critical', 'high', 'medium', 'low')),
            passage text NOT NULL,
            span_start integer NOT NULL CHECK (span_start >= 0),
            span_end integer NOT NULL CHECK (span_end >= span_start),
            question text NOT NULL,
            suggested_wording text,
            status text NOT NULL DEFAULT 'open'
                CHECK (status IN ('open', 'clarified', 'dismissed')),
            resolution_note text,
            resolved_by text,
            resolved_at timestamptz,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            UNIQUE (tenant_id, snapshot_id, req_id, rule_id, span_start, span_end)
        );
        CREATE INDEX idx_clarification_tenant_change
            ON clarification_question (tenant_id, change_id, status);
        CREATE INDEX idx_clarification_tenant_snapshot
            ON clarification_question (tenant_id, snapshot_id, req_id);
        """
    )

    # 3. Requirement traceability links (inferred or human-confirmed code/test links).
    op.execute(
        """
        CREATE TABLE requirement_trace_link (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            change_id uuid NOT NULL REFERENCES change(id),
            req_id text NOT NULL,
            target_type text NOT NULL CHECK (target_type IN ('code', 'test')),
            target_key text NOT NULL,
            status text NOT NULL DEFAULT 'inferred'
                CHECK (status IN ('inferred', 'confirmed')),
            evidence_file text,
            line_start integer,
            line_end integer,
            confirmed_by text,
            confirmed_at timestamptz,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            UNIQUE (tenant_id, change_id, req_id, target_type, target_key)
        );
        CREATE INDEX idx_req_trace_link_tenant_change
            ON requirement_trace_link (tenant_id, change_id, req_id);
        """
    )

    # 4. Core immutability trigger on intent_snapshot (status/confirmation may transition;
    #    extracted requirements and source metadata are immutable).
    op.execute(
        """
        CREATE OR REPLACE FUNCTION odin_intent_snapshot_core_immutable()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
            IF current_setting('odin.purge_active', true) = 'on' THEN
                IF TG_OP = 'DELETE' THEN
                    RETURN OLD;
                END IF;
                RETURN NEW;
            END IF;
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'intent_snapshot rows cannot be deleted'
                    USING ERRCODE = '42501';
            END IF;
            IF OLD.tenant_id IS DISTINCT FROM NEW.tenant_id
               OR OLD.change_id IS DISTINCT FROM NEW.change_id
               OR OLD.version IS DISTINCT FROM NEW.version
               OR OLD.source_evidence_id IS DISTINCT FROM NEW.source_evidence_id
               OR OLD.source_version IS DISTINCT FROM NEW.source_version
               OR OLD.normalized_text_hash IS DISTINCT FROM NEW.normalized_text_hash
               OR OLD.goal IS DISTINCT FROM NEW.goal
               OR OLD.non_goals IS DISTINCT FROM NEW.non_goals
               OR OLD.constraints IS DISTINCT FROM NEW.constraints
               OR OLD.requirements IS DISTINCT FROM NEW.requirements
               OR OLD.criteria_diff IS DISTINCT FROM NEW.criteria_diff THEN
                RAISE EXCEPTION 'intent_snapshot content is immutable; create a new version'
                    USING ERRCODE = '42501';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE TRIGGER trg_intent_snapshot_core_immutable
            BEFORE UPDATE OR DELETE ON intent_snapshot
            FOR EACH ROW EXECUTE FUNCTION odin_intent_snapshot_core_immutable();
        """
    )

    # 5. Forced RLS + least-privilege grants for odin_app (NO DELETE on any table).
    for tbl in (
        "intent_snapshot",
        "clarification_question",
        "requirement_trace_link",
    ):
        op.execute(
            f"""
            ALTER TABLE {tbl} ENABLE ROW LEVEL SECURITY;
            ALTER TABLE {tbl} FORCE ROW LEVEL SECURITY;
            CREATE POLICY tenant_isolation ON {tbl}
                USING (tenant_id = NULLIF(current_setting('odin.tenant_id', true), '')::uuid)
                WITH CHECK (tenant_id = NULLIF(current_setting('odin.tenant_id', true), '')::uuid);
            GRANT SELECT, INSERT, UPDATE ON {tbl} TO odin_app;
            """
        )

    # 6. Update odin_purge_tenant_data to cover the 3 new Step 7 tables.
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
                'requirement_trace_link',
                'clarification_question',
                'intent_snapshot',
                'change_impact',
                'architecture_declaration',
                'graph_edge',
                'graph_node',
                'graph_snapshot',
                'ingest_token',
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
    op.execute("DROP TABLE IF EXISTS requirement_trace_link CASCADE;")
    op.execute("DROP TABLE IF EXISTS clarification_question CASCADE;")
    op.execute("DROP TRIGGER IF EXISTS trg_intent_snapshot_core_immutable ON intent_snapshot;")
    op.execute("DROP FUNCTION IF EXISTS odin_intent_snapshot_core_immutable();")
    op.execute("DROP TABLE IF EXISTS intent_snapshot CASCADE;")
