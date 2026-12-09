"""decisions, drift evaluation, findings, observations, releases, and readiness

Revision ID: 0005_decisions_release
Revises: 0004_agent_governance
Create Date: 2026-12-10
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0005_decisions_release"
down_revision: str | None = "0004_agent_governance"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NEW_TENANT_TABLES = (
    "finding",
    "source_observation",
    "decision",
    "decision_condition",
    "condition_evaluation",
    "decision_validity",
    "reassessment_task",
    "release",
    "release_condition",
    "readiness_assessment",
)

INSERT_ONLY_TABLES = (
    "source_observation",
    "decision_condition",
    "condition_evaluation",
    "decision_validity",
    "readiness_assessment",
)

MUTABLE_NO_DELETE_TABLES = (
    "finding",
    "decision",
    "reassessment_task",
    "release",
    "release_condition",
)


def upgrade() -> None:
    # 1. Enums.
    op.execute(
        """
        CREATE TYPE decision_verdict_enum AS ENUM ('go', 'hold', 'risk_accepted');
        CREATE TYPE condition_result_enum AS ENUM ('satisfied', 'violated', 'unknown');
        CREATE TYPE decision_validity_enum AS ENUM (
            'valid', 'potentially_stale', 'invalid', 'unknown'
        );
        """
    )

    # 2. Minimal finding table (for no_open_findings condition).
    op.execute(
        """
        CREATE TABLE finding (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            change_id uuid NOT NULL REFERENCES change(id),
            severity text NOT NULL
                CHECK (severity IN ('info', 'low', 'medium', 'high', 'critical', 'blocker')),
            status text NOT NULL DEFAULT 'open'
                CHECK (status IN ('open', 'resolved', 'dismissed')),
            source text NOT NULL,
            title text,
            description text,
            evidence_ids uuid[] NOT NULL DEFAULT '{}'::uuid[],
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX ix_finding_tenant_change_status
            ON finding (tenant_id, change_id, status, severity);
        """
    )

    # 3. Append-only source_observation table (refresh, event changelog, manual attestation).
    op.execute(
        """
        CREATE TABLE source_observation (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            source_type text NOT NULL,
            source_external_id text NOT NULL,
            obs_key text NOT NULL,
            observed_value jsonb NOT NULL DEFAULT '{}'::jsonb,
            source_origin text NOT NULL
                CHECK (source_origin IN ('refresh', 'event', 'manual')),
            source_version text,
            evidence_ids uuid[] NOT NULL DEFAULT '{}'::uuid[],
            observed_at timestamptz NOT NULL,
            expires_at timestamptz,
            recorded_by text,
            created_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX ix_source_obs_lookup
            ON source_observation (
                tenant_id, source_type, source_external_id, obs_key, observed_at DESC
            );
        """
    )

    # 4. decision (versioned, immutable verdict/rationale; only status/valid_until change on supersede).
    op.execute(
        """
        CREATE TABLE decision (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            change_id uuid NOT NULL REFERENCES change(id),
            version integer NOT NULL DEFAULT 1,
            verdict decision_verdict_enum NOT NULL,
            rationale text NOT NULL,
            decided_by text NOT NULL,
            decided_at timestamptz NOT NULL DEFAULT now(),
            valid_from timestamptz NOT NULL DEFAULT now(),
            valid_until timestamptz,
            supersedes_id uuid REFERENCES decision(id),
            status text NOT NULL DEFAULT 'current'
                CHECK (status IN ('current', 'superseded')),
            created_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT uq_decision_change_ver UNIQUE (tenant_id, change_id, version)
        );
        CREATE INDEX ix_decision_tenant_change_status
            ON decision (tenant_id, change_id, status, version DESC);
        """
    )

    # 5. decision_condition (insert-only condition definitions bound to a decision version).
    op.execute(
        """
        CREATE TABLE decision_condition (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            decision_id uuid NOT NULL REFERENCES decision(id),
            key text NOT NULL,
            type text NOT NULL,
            params jsonb NOT NULL DEFAULT '{}'::jsonb,
            required boolean NOT NULL DEFAULT true,
            baseline jsonb NOT NULL DEFAULT '{}'::jsonb,
            created_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT uq_decision_condition_key UNIQUE (tenant_id, decision_id, key)
        );
        CREATE INDEX ix_decision_condition_tenant_decision
            ON decision_condition (tenant_id, decision_id);
        """
    )

    # 6. condition_evaluation (append-only evaluation history).
    op.execute(
        """
        CREATE TABLE condition_evaluation (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            decision_id uuid NOT NULL REFERENCES decision(id),
            condition_id uuid NOT NULL REFERENCES decision_condition(id),
            evaluated_at timestamptz NOT NULL DEFAULT now(),
            result condition_result_enum NOT NULL,
            observed jsonb NOT NULL DEFAULT '{}'::jsonb,
            evidence_ids uuid[] NOT NULL DEFAULT '{}'::uuid[],
            source_version text,
            reason text NOT NULL,
            trigger_source text NOT NULL
                CHECK (trigger_source IN ('event', 'schedule', 'manual', 'refresh')),
            created_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX ix_cond_eval_tenant_cond_time
            ON condition_evaluation (tenant_id, condition_id, evaluated_at DESC);
        CREATE INDEX ix_cond_eval_tenant_decision
            ON condition_evaluation (tenant_id, decision_id, evaluated_at DESC);
        """
    )

    # 7. decision_validity (append-only validity transition history).
    op.execute(
        """
        CREATE TABLE decision_validity (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            decision_id uuid NOT NULL REFERENCES decision(id),
            validity decision_validity_enum NOT NULL,
            computed_at timestamptz NOT NULL DEFAULT now(),
            previous_validity decision_validity_enum,
            explanation jsonb NOT NULL DEFAULT '[]'::jsonb,
            created_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX ix_decision_validity_tenant_decision
            ON decision_validity (tenant_id, decision_id, computed_at DESC);
        """
    )

    # 8. reassessment_task (opened when validity flips to potentially_stale or invalid).
    op.execute(
        """
        CREATE TABLE reassessment_task (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            decision_id uuid NOT NULL REFERENCES decision(id),
            reason text NOT NULL,
            status text NOT NULL DEFAULT 'open'
                CHECK (status IN ('open', 'done', 'dismissed')),
            opened_at timestamptz NOT NULL DEFAULT now(),
            resolved_by text,
            resolved_at timestamptz,
            resolution_note text,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX ix_reassessment_tenant_decision_status
            ON reassessment_task (tenant_id, decision_id, status);
        """
    )

    # 9. release, release_condition, readiness_assessment.
    op.execute(
        """
        CREATE TABLE release (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            change_id uuid REFERENCES change(id),
            project_key text,
            version_label text NOT NULL,
            status text NOT NULL DEFAULT 'draft'
                CHECK (status IN ('draft', 'ready', 'blocked', 'released', 'aborted')),
            rollback_analysis jsonb,
            created_by text NOT NULL,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX ix_release_tenant_change ON release (tenant_id, change_id);
        CREATE INDEX ix_release_tenant_created ON release (tenant_id, created_at DESC);
        """
    )

    op.execute(
        """
        CREATE TABLE release_condition (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            release_id uuid NOT NULL REFERENCES release(id),
            key text NOT NULL,
            type text NOT NULL,
            params jsonb NOT NULL DEFAULT '{}'::jsonb,
            required boolean NOT NULL DEFAULT true,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT uq_release_condition_key UNIQUE (tenant_id, release_id, key)
        );
        """
    )

    op.execute(
        """
        CREATE TABLE readiness_assessment (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            release_id uuid NOT NULL REFERENCES release(id),
            computed_at timestamptz NOT NULL DEFAULT now(),
            dimensions jsonb NOT NULL DEFAULT '{}'::jsonb,
            policy_version text NOT NULL DEFAULT 'm9-v1',
            explanation jsonb NOT NULL DEFAULT '{}'::jsonb,
            created_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX ix_readiness_tenant_release
            ON readiness_assessment (tenant_id, release_id, computed_at DESC);
        """
    )

    # 10. Extend approval_request for release approvals, rollback exceptions, & decision approvals.
    op.execute(
        """
        ALTER TABLE approval_request
            ALTER COLUMN execution_id DROP NOT NULL,
            ALTER COLUMN repo DROP NOT NULL,
            ALTER COLUMN resource_path DROP NOT NULL,
            ADD COLUMN approval_type text NOT NULL DEFAULT 'path'
                CHECK (approval_type IN (
                    'path', 'release', 'rollback_exception', 'decision_condition'
                )),
            ADD COLUMN release_id uuid REFERENCES release(id),
            ADD COLUMN decision_id uuid REFERENCES decision(id),
            ADD COLUMN role_or_user text;
        CREATE INDEX ix_approval_tenant_release ON approval_request (tenant_id, release_id, status);
        CREATE INDEX ix_approval_tenant_decision ON approval_request (tenant_id, decision_id, status);
        """
    )

    # 11. Immutability triggers on history / insert-only tables and decision core fields.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION odin_history_immutable()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
            RAISE EXCEPTION 'Table % is append-only/immutable (% denied)', TG_TABLE_NAME, TG_OP
                USING ERRCODE = '42501';
        END;
        $$;

        CREATE OR REPLACE FUNCTION odin_decision_core_immutable()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'decision rows cannot be deleted' USING ERRCODE = '42501';
            END IF;
            IF NEW.verdict IS DISTINCT FROM OLD.verdict
               OR NEW.rationale IS DISTINCT FROM OLD.rationale
               OR NEW.decided_by IS DISTINCT FROM OLD.decided_by
               OR NEW.decided_at IS DISTINCT FROM OLD.decided_at
               OR NEW.version IS DISTINCT FROM OLD.version
               OR NEW.change_id IS DISTINCT FROM OLD.change_id
               OR NEW.supersedes_id IS DISTINCT FROM OLD.supersedes_id THEN
                RAISE EXCEPTION 'decision core fields are immutable; supersede with a new version'
                    USING ERRCODE = '42501';
            END IF;
            RETURN NEW;
        END;
        $$;

        CREATE TRIGGER trg_decision_core_immutable
            BEFORE UPDATE OR DELETE ON decision
            FOR EACH ROW
            EXECUTE FUNCTION odin_decision_core_immutable();
        """
    )
    for tbl in INSERT_ONLY_TABLES:
        op.execute(
            f"""
            CREATE TRIGGER trg_{tbl}_immutable
                BEFORE UPDATE OR DELETE ON {tbl}
                FOR EACH ROW
                EXECUTE FUNCTION odin_history_immutable();
            """
        )

    # 12. Enable & force RLS on every new table.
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

    # 13. Least-privilege grants (NO DELETE on any table; NO UPDATE on history/insert-only tables).
    op.execute(f"REVOKE ALL ON {', '.join(NEW_TENANT_TABLES)} FROM PUBLIC;")
    op.execute(f"GRANT SELECT, INSERT ON {', '.join(INSERT_ONLY_TABLES)} TO odin_app;")
    op.execute(
        f"GRANT SELECT, INSERT, UPDATE ON {', '.join(MUTABLE_NO_DELETE_TABLES)} TO odin_app;"
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS trg_decision_core_immutable ON decision;")
    for tbl in INSERT_ONLY_TABLES:
        op.execute(f"DROP TRIGGER IF EXISTS trg_{tbl}_immutable ON {tbl};")
    op.execute("DROP FUNCTION IF EXISTS odin_decision_core_immutable();")
    op.execute("DROP FUNCTION IF EXISTS odin_history_immutable();")
    op.execute(
        """
        ALTER TABLE approval_request
            DROP COLUMN IF EXISTS role_or_user,
            DROP COLUMN IF EXISTS decision_id,
            DROP COLUMN IF EXISTS release_id,
            DROP COLUMN IF EXISTS approval_type;
        """
    )
    for table in reversed(NEW_TENANT_TABLES):
        op.execute(f"DROP TABLE IF EXISTS {table} CASCADE;")
    op.execute("DROP TYPE IF EXISTS decision_validity_enum;")
    op.execute("DROP TYPE IF EXISTS condition_result_enum;")
    op.execute("DROP TYPE IF EXISTS decision_verdict_enum;")
