"""dependency graph, blast radius, ingest tokens, architecture declarations, and change impact

Revision ID: 0008_dependency_graph
Revises: 0007_production_ops
Create Date: 2026-12-12
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0008_dependency_graph"
down_revision: str | None = "0007_production_ops"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NEW_TENANT_TABLES = (
    "ingest_token",
    "graph_snapshot",
    "graph_node",
    "graph_edge",
    "architecture_declaration",
    "change_impact",
)

INSERT_ONLY_TABLES = (
    "graph_snapshot",
    "graph_node",
    "graph_edge",
    "architecture_declaration",
    "change_impact",
)


def upgrade() -> None:
    # 1. Ingest tokens (SHA-256 hash only, scoped to tenant + repository + graph:write).
    op.execute(
        """
        CREATE TABLE ingest_token (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            repository_id uuid NOT NULL REFERENCES repository(id),
            token_hash text NOT NULL,
            scope text NOT NULL DEFAULT 'graph:write',
            label text,
            expires_at timestamptz NOT NULL,
            revoked_at timestamptz,
            created_by text NOT NULL,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT uq_ingest_token_hash UNIQUE (token_hash),
            CONSTRAINT ck_ingest_token_scope CHECK (scope = 'graph:write')
        );
        CREATE INDEX ix_ingest_token_tenant_repo ON ingest_token (tenant_id, repository_id);
        """
    )

    # 2. Immutable graph snapshots (idempotent on tenant + repository + commit_sha).
    op.execute(
        """
        CREATE TABLE graph_snapshot (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            repository_id uuid NOT NULL REFERENCES repository(id),
            commit_sha text NOT NULL,
            parent_sha text,
            indexer_version text NOT NULL,
            node_count integer NOT NULL DEFAULT 0,
            edge_count integer NOT NULL DEFAULT 0,
            truncated boolean NOT NULL DEFAULT false,
            jira_keys text[] NOT NULL DEFAULT '{}'::text[],
            changed_nodes jsonb NOT NULL DEFAULT '[]'::jsonb,
            skipped_files jsonb NOT NULL DEFAULT '[]'::jsonb,
            created_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT uq_graph_snapshot_repo_commit UNIQUE (tenant_id, repository_id, commit_sha)
        );
        CREATE INDEX ix_graph_snapshot_tenant_repo_created
            ON graph_snapshot (tenant_id, repository_id, created_at DESC);
        """
    )

    # 3. Structural graph nodes (identifiers, paths, line numbers ONLY — never source code).
    op.execute(
        """
        CREATE TABLE graph_node (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            snapshot_id uuid NOT NULL REFERENCES graph_snapshot(id),
            node_key text NOT NULL,
            kind text NOT NULL,
            path text NOT NULL,
            symbol text,
            language text NOT NULL DEFAULT 'unknown',
            component text,
            line_start integer,
            line_end integer,
            created_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT uq_graph_node_snap_key UNIQUE (tenant_id, snapshot_id, node_key)
        );
        CREATE INDEX ix_graph_node_tenant_snap_path ON graph_node (tenant_id, snapshot_id, path);
        CREATE INDEX ix_graph_node_tenant_snap_comp ON graph_node (tenant_id, snapshot_id, component);
        """
    )

    # 4. Structural graph edges (resolution + file/line provenance ONLY).
    op.execute(
        """
        CREATE TABLE graph_edge (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            snapshot_id uuid NOT NULL REFERENCES graph_snapshot(id),
            src_key text NOT NULL,
            dst_key text NOT NULL,
            relation text NOT NULL,
            resolution text NOT NULL,
            file text NOT NULL,
            line_start integer NOT NULL,
            line_end integer NOT NULL,
            created_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT ck_graph_edge_resolution CHECK (
                resolution IN ('static', 'external', 'unresolved')
            )
        );
        CREATE INDEX ix_graph_edge_tenant_snap_src ON graph_edge (tenant_id, snapshot_id, src_key);
        CREATE INDEX ix_graph_edge_tenant_snap_dst ON graph_edge (tenant_id, snapshot_id, dst_key);
        """
    )

    # 5. Architecture declaration attached to a snapshot (`odin-architecture.yml`).
    op.execute(
        """
        CREATE TABLE architecture_declaration (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            snapshot_id uuid NOT NULL REFERENCES graph_snapshot(id),
            components jsonb NOT NULL DEFAULT '[]'::jsonb,
            allowed_deps jsonb NOT NULL DEFAULT '{}'::jsonb,
            rules jsonb NOT NULL DEFAULT '[]'::jsonb,
            created_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT uq_arch_decl_snapshot UNIQUE (tenant_id, snapshot_id)
        );
        """
    )

    # 6. Computed Change impact records (append-only history).
    op.execute(
        """
        CREATE TABLE change_impact (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            change_id uuid NOT NULL REFERENCES change(id),
            repository_id uuid NOT NULL REFERENCES repository(id),
            base_snapshot_id uuid REFERENCES graph_snapshot(id),
            head_snapshot_id uuid NOT NULL REFERENCES graph_snapshot(id),
            computed_at timestamptz NOT NULL DEFAULT now(),
            summary jsonb NOT NULL DEFAULT '{}'::jsonb,
            created_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX ix_change_impact_tenant_change_computed
            ON change_impact (tenant_id, change_id, computed_at DESC);
        """
    )

    # 7. Extend `finding` for idempotent architecture-rule violation attribution.
    op.execute(
        """
        ALTER TABLE finding
            ADD COLUMN IF NOT EXISTS fingerprint text,
            ADD COLUMN IF NOT EXISTS rule_id text,
            ADD COLUMN IF NOT EXISTS introduced_by_commit text,
            ADD COLUMN IF NOT EXISTS details jsonb NOT NULL DEFAULT '{}'::jsonb;
        CREATE UNIQUE INDEX IF NOT EXISTS uq_finding_tenant_change_fp
            ON finding (tenant_id, change_id, fingerprint)
            WHERE fingerprint IS NOT NULL;
        """
    )

    # 8. Forced RLS + least-privilege grants (NO DELETE for odin_app).
    for tbl in NEW_TENANT_TABLES:
        op.execute(
            f"""
            ALTER TABLE {tbl} ENABLE ROW LEVEL SECURITY;
            ALTER TABLE {tbl} FORCE ROW LEVEL SECURITY;
            CREATE POLICY {tbl}_tenant_isolation ON {tbl}
                USING (tenant_id = NULLIF(current_setting('odin.tenant_id', true), '')::uuid)
                WITH CHECK (tenant_id = NULLIF(current_setting('odin.tenant_id', true), '')::uuid);
            REVOKE ALL ON {tbl} FROM PUBLIC;
            """
        )

    op.execute("GRANT SELECT, INSERT, UPDATE ON ingest_token TO odin_app;")
    for tbl in INSERT_ONLY_TABLES:
        op.execute(f"GRANT SELECT, INSERT ON {tbl} TO odin_app;")
        op.execute(
            f"""
            CREATE TRIGGER trg_{tbl}_immutable
                BEFORE UPDATE OR DELETE ON {tbl}
                FOR EACH ROW
                EXECUTE FUNCTION odin_history_immutable();
            """
        )

    # 9. Narrow SECURITY DEFINER ingest-token lookup by SHA-256 hash (fixed search_path, no PUBLIC).
    op.execute(
        """
        CREATE OR REPLACE FUNCTION odin_lookup_ingest_token(p_token_hash text)
        RETURNS TABLE (
            token_id uuid,
            tenant_id uuid,
            repository_id uuid,
            scope text,
            expires_at timestamptz,
            revoked_at timestamptz
        )
        LANGUAGE sql
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
            SELECT id, tenant_id, repository_id, scope, expires_at, revoked_at
            FROM ingest_token
            WHERE token_hash = p_token_hash
            LIMIT 1;
        $$;
        REVOKE ALL ON FUNCTION odin_lookup_ingest_token(text) FROM PUBLIC;
        GRANT EXECUTE ON FUNCTION odin_lookup_ingest_token(text) TO odin_app;
        """
    )

    # 10. Update `odin_purge_tenant_data` to include all 6 new dependency-graph tables.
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
    op.execute("DROP FUNCTION IF EXISTS odin_lookup_ingest_token(text);")
    op.execute("DROP INDEX IF EXISTS uq_finding_tenant_change_fp;")
    op.execute(
        """
        ALTER TABLE finding
            DROP COLUMN IF EXISTS details,
            DROP COLUMN IF EXISTS introduced_by_commit,
            DROP COLUMN IF EXISTS rule_id,
            DROP COLUMN IF EXISTS fingerprint;
        """
    )
    for tbl in reversed(NEW_TENANT_TABLES):
        op.execute(f"DROP TABLE IF EXISTS {tbl} CASCADE;")
