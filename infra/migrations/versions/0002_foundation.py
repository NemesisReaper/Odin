"""foundation schema: tenancy, RLS, evidence, audit_event, idempotency, run_provenance

Revision ID: 0002_foundation
Revises: 0001
Create Date: 2026-12-09
"""

import os
from collections.abc import Sequence

from alembic import op

revision: str = "0002_foundation"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TENANT_TABLES = (
    "project",
    "repository",
    "app_user",
    "change",
    "evidence",
    "change_evidence",
    "audit_event",
    "task",
    "assessment",
    "idempotency_key",
    "run_provenance",
)

MUTABLE_TENANT_TABLES = (
    "project",
    "repository",
    "app_user",
    "change",
    "evidence",
    "change_evidence",
    "task",
    "assessment",
    "idempotency_key",
    "run_provenance",
)


def _pg_literal(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def upgrade() -> None:
    app_pw = _pg_literal(os.environ.get("ODIN_APP_PASSWORD", "change-me-locally"))
    is_prod = os.environ.get("ODIN_ENV", "development").strip().lower() == "production"
    maint_pw = _pg_literal(os.environ.get("ODIN_MAINT_PASSWORD", "change-me-locally"))

    # 1. Roles: odin_app (runtime, non-superuser, NOBYPASSRLS).
    # `odin_audit_maint` is a test-only role and is NEVER created in production.
    op.execute(
        f"""
        DO $$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'odin_app') THEN
                CREATE ROLE odin_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS
                    PASSWORD {app_pw};
            ELSE
                ALTER ROLE odin_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS
                    PASSWORD {app_pw};
            END IF;
        END
        $$;
        """
    )
    op.execute("GRANT USAGE ON SCHEMA public TO odin_app;")
    if not is_prod:
        op.execute(
            f"""
            DO $$
            BEGIN
                IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'odin_audit_maint') THEN
                    CREATE ROLE odin_audit_maint LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
                        NOINHERIT NOBYPASSRLS PASSWORD {maint_pw};
                ELSE
                    ALTER ROLE odin_audit_maint WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE
                        NOINHERIT NOBYPASSRLS PASSWORD {maint_pw};
                END IF;
            END
            $$;
            """
        )
        op.execute("GRANT USAGE ON SCHEMA public TO odin_audit_maint;")

    # 2. Evidence type enum.
    op.execute(
        """
        CREATE TYPE evidence_type_enum AS ENUM (
            'direct_observation',
            'explicit_human_statement',
            'approved_decision',
            'code_derived_fact',
            'test_result',
            'agent_inference',
            'historical_outcome'
        );
        """
    )

    # 3. Core tenancy table.
    op.execute(
        """
        CREATE TABLE tenant (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            cloud_id text NOT NULL,
            installation_id text NOT NULL,
            site_url text,
            environment text NOT NULL,
            status text NOT NULL DEFAULT 'active',
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT uq_tenant_identity UNIQUE (cloud_id, installation_id, environment)
        );
        """
    )

    # 4. Tenant-owned tables.
    op.execute(
        """
        CREATE TABLE project (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            source_type text NOT NULL,
            external_id text NOT NULL,
            key text,
            name text,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT uq_project_source UNIQUE (tenant_id, source_type, external_id)
        );
        CREATE INDEX ix_project_tenant_key ON project (tenant_id, key);
        """
    )

    op.execute(
        """
        CREATE TABLE repository (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            project_id uuid REFERENCES project(id),
            source_type text NOT NULL,
            external_id text NOT NULL,
            slug text,
            name text,
            url text,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT uq_repository_source UNIQUE (tenant_id, source_type, external_id)
        );
        CREATE INDEX ix_repository_tenant_project ON repository (tenant_id, project_id);
        """
    )

    op.execute(
        """
        CREATE TABLE app_user (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            external_account_id text NOT NULL,
            display_name text,
            email text,
            role text NOT NULL DEFAULT 'member',
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT uq_app_user_external UNIQUE (tenant_id, external_account_id)
        );
        CREATE INDEX ix_app_user_tenant_created ON app_user (tenant_id, created_at DESC);
        """
    )

    op.execute(
        """
        CREATE TABLE change (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            project_id uuid REFERENCES project(id),
            repository_id uuid REFERENCES repository(id),
            source_type text NOT NULL,
            source_external_id text NOT NULL,
            source_verified boolean NOT NULL DEFAULT false,
            title text,
            status text NOT NULL DEFAULT 'open',
            created_by text,
            version integer NOT NULL DEFAULT 1,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT uq_change_source UNIQUE (tenant_id, source_type, source_external_id)
        );
        CREATE INDEX ix_change_tenant_source_ext ON change (tenant_id, source_external_id);
        CREATE INDEX ix_change_tenant_created ON change (tenant_id, created_at DESC);
        """
    )

    op.execute(
        """
        CREATE TABLE evidence (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            project_id uuid REFERENCES project(id),
            source_type text NOT NULL,
            source_external_id text NOT NULL,
            source_url text,
            source_version text,
            content_hash text NOT NULL,
            excerpt text NOT NULL,
            observed_at timestamptz NOT NULL,
            valid_from timestamptz NOT NULL,
            valid_until timestamptz,
            evidence_type evidence_type_enum NOT NULL,
            confidence double precision,
            provenance jsonb NOT NULL DEFAULT '{}'::jsonb,
            access_scope text NOT NULL DEFAULT 'tenant',
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT ck_evidence_confidence CHECK (
                confidence IS NULL OR (confidence >= 0.0 AND confidence <= 1.0)
            )
        );
        CREATE INDEX ix_evidence_tenant_source ON evidence (tenant_id, source_type, source_external_id);
        CREATE INDEX ix_evidence_tenant_type ON evidence (tenant_id, evidence_type);
        CREATE INDEX ix_evidence_tenant_observed ON evidence (tenant_id, observed_at DESC);
        """
    )

    op.execute(
        """
        CREATE TABLE change_evidence (
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            change_id uuid NOT NULL REFERENCES change(id),
            evidence_id uuid NOT NULL REFERENCES evidence(id),
            created_at timestamptz NOT NULL DEFAULT now(),
            PRIMARY KEY (tenant_id, change_id, evidence_id)
        );
        CREATE INDEX ix_change_evidence_tenant_evidence ON change_evidence (tenant_id, evidence_id);
        """
    )

    op.execute(
        """
        CREATE TABLE audit_event (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            seq bigint NOT NULL,
            actor_type text NOT NULL,
            actor_id text NOT NULL,
            action text NOT NULL,
            target_type text NOT NULL,
            target_id text NOT NULL,
            outcome text NOT NULL,
            trace_id text,
            request_id text,
            evidence_ids uuid[] NOT NULL DEFAULT '{}'::uuid[],
            payload jsonb NOT NULL DEFAULT '{}'::jsonb,
            prev_hash text NOT NULL,
            hash text NOT NULL,
            created_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT uq_audit_event_tenant_seq UNIQUE (tenant_id, seq)
        );
        CREATE INDEX ix_audit_event_tenant_target ON audit_event (tenant_id, target_type, target_id, seq DESC);
        CREATE INDEX ix_audit_event_tenant_created ON audit_event (tenant_id, created_at DESC);
        CREATE INDEX ix_audit_event_tenant_trace ON audit_event (tenant_id, trace_id);
        """
    )

    op.execute(
        """
        CREATE TABLE task (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            change_id uuid REFERENCES change(id),
            task_type text NOT NULL,
            status text NOT NULL DEFAULT 'pending',
            payload jsonb NOT NULL DEFAULT '{}'::jsonb,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX ix_task_tenant_status ON task (tenant_id, status);
        CREATE INDEX ix_task_tenant_change ON task (tenant_id, change_id);
        """
    )

    op.execute(
        """
        CREATE TABLE assessment (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            change_id uuid REFERENCES change(id),
            kind text NOT NULL,
            status text NOT NULL DEFAULT 'draft',
            summary text,
            score double precision,
            evidence_ids uuid[] NOT NULL DEFAULT '{}'::uuid[],
            details jsonb NOT NULL DEFAULT '{}'::jsonb,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX ix_assessment_tenant_change ON assessment (tenant_id, change_id);
        """
    )

    op.execute(
        """
        CREATE TABLE idempotency_key (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            key text NOT NULL,
            request_fingerprint text NOT NULL,
            response_status integer NOT NULL,
            response_body jsonb NOT NULL,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT uq_idempotency_key_tenant_key UNIQUE (tenant_id, key)
        );
        CREATE INDEX ix_idempotency_key_tenant_created ON idempotency_key (tenant_id, created_at DESC);
        """
    )

    op.execute(
        """
        CREATE TABLE run_provenance (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            agent_ref text NOT NULL,
            task_id uuid REFERENCES task(id),
            model_id text,
            prompt_template_version text,
            context_snapshot_ids uuid[] NOT NULL DEFAULT '{}'::uuid[],
            tool_schema_hashes jsonb NOT NULL DEFAULT '{}'::jsonb,
            patch_hashes jsonb NOT NULL DEFAULT '{}'::jsonb,
            environment jsonb NOT NULL DEFAULT '{}'::jsonb,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX ix_run_provenance_tenant_task ON run_provenance (tenant_id, task_id);
        CREATE INDEX ix_run_provenance_tenant_created ON run_provenance (tenant_id, created_at DESC);
        """
    )

    # 5. Provision-on-first-verified-request helper (SECURITY DEFINER so odin_app cannot enumerate tenants).
    op.execute(
        """
        CREATE OR REPLACE FUNCTION odin_provision_tenant(
            p_cloud_id text,
            p_installation_id text,
            p_site_url text,
            p_environment text
        ) RETURNS uuid
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        DECLARE
            v_tenant_id uuid;
        BEGIN
            INSERT INTO tenant (cloud_id, installation_id, site_url, environment)
            VALUES (p_cloud_id, p_installation_id, p_site_url, p_environment)
            ON CONFLICT (cloud_id, installation_id, environment)
            DO UPDATE SET
                site_url = COALESCE(EXCLUDED.site_url, tenant.site_url),
                updated_at = now()
            RETURNING id INTO v_tenant_id;
            RETURN v_tenant_id;
        END;
        $$;
        """
    )

    # 6. Append-only trigger on audit_event. Only odin_audit_maint (tamper tests) is exempt.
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
            RAISE EXCEPTION 'audit_event is append-only: % denied for role %', TG_OP, current_user
                USING ERRCODE = '42501';
        END;
        $$;

        CREATE TRIGGER trg_audit_event_immutable
            BEFORE UPDATE OR DELETE ON audit_event
            FOR EACH ROW
            EXECUTE FUNCTION odin_audit_event_immutable();
        """
    )

    # 7. Row-level security (ENABLE + FORCE) on tenant and every tenant-owned table.
    op.execute(
        """
        ALTER TABLE tenant ENABLE ROW LEVEL SECURITY;
        ALTER TABLE tenant FORCE ROW LEVEL SECURITY;
        CREATE POLICY tenant_self_isolation ON tenant
            USING (id = NULLIF(current_setting('odin.tenant_id', true), '')::uuid)
            WITH CHECK (id = NULLIF(current_setting('odin.tenant_id', true), '')::uuid);
        """
    )
    for table in TENANT_TABLES:
        op.execute(
            f"""
            ALTER TABLE {table} ENABLE ROW LEVEL SECURITY;
            ALTER TABLE {table} FORCE ROW LEVEL SECURITY;
            CREATE POLICY {table}_tenant_isolation ON {table}
                USING (tenant_id = NULLIF(current_setting('odin.tenant_id', true), '')::uuid)
                WITH CHECK (tenant_id = NULLIF(current_setting('odin.tenant_id', true), '')::uuid);
            """
        )

    # 8. Least-privilege grants.
    op.execute("REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC;")
    op.execute("GRANT SELECT ON tenant TO odin_app;")
    op.execute(
        f"GRANT SELECT, INSERT, UPDATE ON {', '.join(MUTABLE_TENANT_TABLES)} TO odin_app;"
    )
    op.execute("GRANT SELECT, INSERT ON audit_event TO odin_app;")
    if not is_prod:
        op.execute("GRANT SELECT, UPDATE, DELETE ON audit_event TO odin_audit_maint;")
    op.execute(
        "REVOKE ALL ON FUNCTION odin_provision_tenant(text, text, text, text) FROM PUBLIC;"
    )
    op.execute(
        "GRANT EXECUTE ON FUNCTION odin_provision_tenant(text, text, text, text) TO odin_app;"
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS trg_audit_event_immutable ON audit_event;")
    op.execute("DROP FUNCTION IF EXISTS odin_audit_event_immutable();")
    op.execute("DROP FUNCTION IF EXISTS odin_provision_tenant(text, text, text, text);")
    for table in reversed(TENANT_TABLES):
        op.execute(f"DROP TABLE IF EXISTS {table} CASCADE;")
    op.execute("DROP TABLE IF EXISTS tenant CASCADE;")
    op.execute("DROP TYPE IF EXISTS evidence_type_enum;")
