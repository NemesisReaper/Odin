"""agent governance: agents, immutable task_contracts, executions, credentials, leases, fencing, policy_decision, approvals

Revision ID: 0004_agent_governance
Revises: 0003_connectors_sync
Create Date: 2026-12-10
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0004_agent_governance"
down_revision: str | None = "0003_connectors_sync"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

NEW_TENANT_TABLES = (
    "agent",
    "agent_capability",
    "task_contract",
    "agent_execution",
    "agent_credential",
    "fencing_counter",
    "lease",
    "policy_decision",
    "approval_request",
)

MUTABLE_TABLES = (
    "agent",
    "agent_capability",
    "agent_execution",
    "agent_credential",
    "fencing_counter",
    "lease",
    "approval_request",
)

INSERT_ONLY_TABLES = (
    "task_contract",
    "policy_decision",
)


def upgrade() -> None:
    # 1. agent (trust_state constrained to 'unrated' only).
    op.execute(
        """
        CREATE TABLE agent (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            name text NOT NULL,
            owner text NOT NULL,
            provider text,
            model text,
            environment text NOT NULL DEFAULT 'development',
            status text NOT NULL DEFAULT 'active'
                CHECK (status IN ('active', 'suspended', 'revoked')),
            trust_state text NOT NULL DEFAULT 'unrated'
                CHECK (trust_state = 'unrated'),
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX ix_agent_tenant_status ON agent (tenant_id, status);
        CREATE INDEX ix_agent_tenant_name ON agent (tenant_id, name);
        """
    )

    # 2. agent_capability (versioned descriptors).
    op.execute(
        """
        CREATE TABLE agent_capability (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            agent_id uuid NOT NULL REFERENCES agent(id),
            version integer NOT NULL DEFAULT 1,
            descriptor jsonb NOT NULL DEFAULT '{}'::jsonb,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT uq_agent_capability_ver UNIQUE (tenant_id, agent_id, version)
        );
        """
    )

    # 3. task_contract (versioned, immutable rows; amendments insert a new version).
    op.execute(
        """
        CREATE TABLE task_contract (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            contract_key uuid NOT NULL,
            version integer NOT NULL DEFAULT 1,
            change_id uuid NOT NULL REFERENCES change(id),
            repo text NOT NULL,
            allowed_paths jsonb NOT NULL DEFAULT '[]'::jsonb,
            prohibited_paths jsonb NOT NULL DEFAULT '[]'::jsonb,
            allowed_tools jsonb NOT NULL DEFAULT '[]'::jsonb,
            requires_approval_paths jsonb NOT NULL DEFAULT '[]'::jsonb,
            max_tool_calls integer,
            max_files_touched integer,
            expires_at timestamptz,
            created_by text NOT NULL,
            amended_by text,
            created_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT uq_task_contract_ver UNIQUE (tenant_id, contract_key, version)
        );
        CREATE INDEX ix_task_contract_tenant_change ON task_contract (tenant_id, change_id);
        """
    )

    # 4. agent_execution.
    op.execute(
        """
        CREATE TABLE agent_execution (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            agent_id uuid NOT NULL REFERENCES agent(id),
            change_id uuid NOT NULL REFERENCES change(id),
            contract_id uuid NOT NULL REFERENCES task_contract(id),
            contract_version integer NOT NULL,
            status text NOT NULL DEFAULT 'running'
                CHECK (status IN (
                    'pending', 'running', 'succeeded', 'failed',
                    'timed_out', 'suspended', 'revoked', 'scope_violation'
                )),
            tool_calls_used integer NOT NULL DEFAULT 0,
            last_heartbeat_at timestamptz NOT NULL DEFAULT now(),
            started_at timestamptz NOT NULL DEFAULT now(),
            ended_at timestamptz,
            reason text,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX ix_agent_execution_tenant_change
            ON agent_execution (tenant_id, change_id, status);
        CREATE INDEX ix_agent_execution_tenant_hb
            ON agent_execution (tenant_id, status, last_heartbeat_at);
        """
    )

    # 5. agent_credential (stores sha256 token_hash ONLY, never raw tokens).
    op.execute(
        """
        CREATE TABLE agent_credential (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            execution_id uuid NOT NULL REFERENCES agent_execution(id),
            token_hash text NOT NULL UNIQUE,
            repo text NOT NULL,
            change_id uuid NOT NULL REFERENCES change(id),
            allowed_tools jsonb NOT NULL DEFAULT '[]'::jsonb,
            expires_at timestamptz NOT NULL,
            revoked_at timestamptz,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX ix_agent_credential_tenant_exec
            ON agent_credential (tenant_id, execution_id);
        """
    )

    # 6. fencing_counter (per tenant + repo monotonic counter).
    op.execute(
        """
        CREATE TABLE fencing_counter (
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            repo text NOT NULL,
            current_token bigint NOT NULL DEFAULT 0,
            updated_at timestamptz NOT NULL DEFAULT now(),
            PRIMARY KEY (tenant_id, repo)
        );
        """
    )

    # 7. lease (exclusive resource leases with monotonic fencing_token).
    op.execute(
        """
        CREATE TABLE lease (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            repo text NOT NULL,
            resource_path text NOT NULL,
            mode text NOT NULL DEFAULT 'exclusive'
                CHECK (mode = 'exclusive'),
            owner_execution_id uuid NOT NULL REFERENCES agent_execution(id),
            change_id uuid NOT NULL REFERENCES change(id),
            status text NOT NULL DEFAULT 'active'
                CHECK (status IN ('active', 'released', 'expired', 'revoked_frozen')),
            fencing_token bigint NOT NULL,
            expires_at timestamptz NOT NULL,
            acquired_at timestamptz NOT NULL DEFAULT now(),
            released_at timestamptz,
            release_reason text,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX ix_lease_tenant_repo_status
            ON lease (tenant_id, repo, status, expires_at);
        CREATE INDEX ix_lease_tenant_owner ON lease (tenant_id, owner_execution_id);
        CREATE INDEX ix_lease_tenant_change ON lease (tenant_id, change_id);
        """
    )

    # 8. policy_decision (append-only log of policy evaluations).
    op.execute(
        """
        CREATE TABLE policy_decision (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            execution_id uuid NOT NULL REFERENCES agent_execution(id),
            change_id uuid REFERENCES change(id),
            tool text NOT NULL,
            target text NOT NULL,
            decision text NOT NULL CHECK (decision IN ('allow', 'deny')),
            code text NOT NULL,
            rule_id text NOT NULL,
            reason text,
            trace_id text,
            created_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX ix_policy_decision_tenant_exec
            ON policy_decision (tenant_id, execution_id, created_at DESC);
        CREATE INDEX ix_policy_decision_tenant_change
            ON policy_decision (tenant_id, change_id, created_at DESC);
        """
    )

    # 9. approval_request (human approval gate for protected paths).
    op.execute(
        """
        CREATE TABLE approval_request (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            execution_id uuid NOT NULL REFERENCES agent_execution(id),
            change_id uuid NOT NULL REFERENCES change(id),
            repo text NOT NULL,
            resource_path text NOT NULL,
            reason text NOT NULL,
            status text NOT NULL DEFAULT 'pending'
                CHECK (status IN ('pending', 'approved', 'rejected')),
            decided_by text,
            decision_reason text,
            decided_at timestamptz,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now()
        );
        CREATE INDEX ix_approval_request_tenant_exec
            ON approval_request (tenant_id, execution_id, resource_path, status);
        CREATE INDEX ix_approval_request_tenant_change
            ON approval_request (tenant_id, change_id);
        """
    )

    # 10. Immutability trigger on task_contract (insert-only versions).
    op.execute(
        """
        CREATE OR REPLACE FUNCTION odin_task_contract_immutable()
        RETURNS trigger
        LANGUAGE plpgsql
        AS $$
        BEGIN
            RAISE EXCEPTION 'task_contract rows are immutable; insert a new version instead'
                USING ERRCODE = '42501';
        END;
        $$;

        CREATE TRIGGER trg_task_contract_immutable
            BEFORE UPDATE OR DELETE ON task_contract
            FOR EACH ROW
            EXECUTE FUNCTION odin_task_contract_immutable();
        """
    )

    # 11. Narrow SECURITY DEFINER credential lookup by sha256 hash (resolves tenant before RLS).
    op.execute(
        """
        CREATE OR REPLACE FUNCTION odin_lookup_agent_credential(p_token_hash text)
        RETURNS TABLE (
            credential_id uuid,
            tenant_id uuid,
            execution_id uuid,
            repo text,
            change_id uuid,
            allowed_tools jsonb,
            expires_at timestamptz,
            revoked_at timestamptz
        )
        LANGUAGE sql
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
            SELECT c.id, c.tenant_id, c.execution_id, c.repo, c.change_id,
                   c.allowed_tools, c.expires_at, c.revoked_at
            FROM agent_credential c
            WHERE c.token_hash = p_token_hash
            LIMIT 1;
        $$;
        """
    )

    # 12. Enable & force RLS on all 9 new tables.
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

    # 13. Least-privilege grants (NO DELETE on any table; NO UPDATE on task_contract/policy_decision).
    op.execute(f"REVOKE ALL ON {', '.join(NEW_TENANT_TABLES)} FROM PUBLIC;")
    op.execute(f"GRANT SELECT, INSERT, UPDATE ON {', '.join(MUTABLE_TABLES)} TO odin_app;")
    op.execute(f"GRANT SELECT, INSERT ON {', '.join(INSERT_ONLY_TABLES)} TO odin_app;")
    op.execute("REVOKE ALL ON FUNCTION odin_lookup_agent_credential(text) FROM PUBLIC;")
    op.execute("GRANT EXECUTE ON FUNCTION odin_lookup_agent_credential(text) TO odin_app;")


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS odin_lookup_agent_credential(text);")
    op.execute("DROP TRIGGER IF EXISTS trg_task_contract_immutable ON task_contract;")
    op.execute("DROP FUNCTION IF EXISTS odin_task_contract_immutable();")
    for table in reversed(NEW_TENANT_TABLES):
        op.execute(f"DROP TABLE IF EXISTS {table} CASCADE;")
