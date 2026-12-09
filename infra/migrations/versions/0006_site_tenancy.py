"""site-level tenancy (cloud_id + environment) and per-product tenant_installation table

Revision ID: 0006_site_tenancy
Revises: 0005_decisions_release
Create Date: 2026-12-10
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0006_site_tenancy"
down_revision: str | None = "0005_decisions_release"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # 1. Per-product installation mapping table (one site tenant can have Jira, Confluence, etc.).
    op.execute(
        """
        CREATE TABLE tenant_installation (
            id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
            tenant_id uuid NOT NULL REFERENCES tenant(id),
            installation_id text NOT NULL,
            product text NOT NULL DEFAULT 'unknown',
            api_base_url text,
            status text NOT NULL DEFAULT 'active',
            uninstalled_at timestamptz,
            created_at timestamptz NOT NULL DEFAULT now(),
            updated_at timestamptz NOT NULL DEFAULT now(),
            CONSTRAINT uq_tenant_installation_id UNIQUE (installation_id),
            CONSTRAINT ck_tenant_installation_product CHECK (
                product IN ('jira', 'confluence', 'unknown')
            ),
            CONSTRAINT ck_tenant_installation_status CHECK (
                status IN ('active', 'uninstalled')
            )
        );
        CREATE INDEX ix_tenant_installation_tenant_status
            ON tenant_installation (tenant_id, status);
        """
    )

    # 2. Backfill existing tenant rows into tenant_installation before dropping tenant.installation_id.
    op.execute(
        """
        INSERT INTO tenant_installation (tenant_id, installation_id, product, status, created_at, updated_at)
        SELECT id, installation_id, 'unknown', 'active', created_at, updated_at
        FROM tenant
        ON CONFLICT (installation_id) DO NOTHING;
        """
    )

    # 3. Switch tenant identity from (cloud_id, installation_id, environment) to (cloud_id, environment).
    op.execute("ALTER TABLE tenant DROP CONSTRAINT IF EXISTS uq_tenant_identity;")
    op.execute(
        "ALTER TABLE tenant ADD CONSTRAINT uq_tenant_site UNIQUE (cloud_id, environment);"
    )
    op.execute("ALTER TABLE tenant DROP COLUMN IF EXISTS installation_id;")
    op.execute(
        """
        ALTER TABLE tenant ADD CONSTRAINT ck_tenant_status CHECK (
            status IN ('active', 'pending_deletion', 'uninstalled')
        );
        """
    )

    # 4. Forced RLS + least-privilege grants on tenant_installation (no DELETE for odin_app).
    op.execute(
        """
        ALTER TABLE tenant_installation ENABLE ROW LEVEL SECURITY;
        ALTER TABLE tenant_installation FORCE ROW LEVEL SECURITY;
        CREATE POLICY tenant_installation_tenant_isolation ON tenant_installation
            USING (tenant_id = NULLIF(current_setting('odin.tenant_id', true), '')::uuid)
            WITH CHECK (tenant_id = NULLIF(current_setting('odin.tenant_id', true), '')::uuid);
        """
    )
    op.execute("REVOKE ALL ON tenant_installation FROM PUBLIC;")
    op.execute("GRANT SELECT, INSERT, UPDATE ON tenant_installation TO odin_app;")

    # 5. Replace odin_provision_tenant (SECURITY DEFINER, fixed search_path, EXECUTE only for odin_app).
    # Resolves the site tenant by (cloud_id, environment), upserts tenant_installation, and REJECTS
    # any installation_id already bound to a different site tenant.
    op.execute("DROP FUNCTION IF EXISTS odin_provision_tenant(text, text, text, text);")
    op.execute(
        """
        CREATE OR REPLACE FUNCTION odin_provision_tenant(
            p_cloud_id text,
            p_installation_id text,
            p_site_url text,
            p_environment text,
            p_product text DEFAULT 'unknown',
            p_api_base_url text DEFAULT NULL
        ) RETURNS uuid
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        DECLARE
            v_tenant_id uuid;
            v_existing_tenant_id uuid;
            v_existing_cloud_id text;
            v_existing_env text;
            v_product text;
        BEGIN
            v_product := CASE
                WHEN p_product IN ('jira', 'confluence', 'unknown') THEN p_product
                ELSE 'unknown'
            END;

            SELECT ti.tenant_id, t.cloud_id, t.environment
            INTO v_existing_tenant_id, v_existing_cloud_id, v_existing_env
            FROM tenant_installation ti
            JOIN tenant t ON t.id = ti.tenant_id
            WHERE ti.installation_id = p_installation_id;

            IF v_existing_tenant_id IS NOT NULL
               AND (v_existing_cloud_id <> p_cloud_id OR v_existing_env <> p_environment) THEN
                RAISE EXCEPTION 'installation_id % is already linked to a different tenant',
                    p_installation_id
                    USING ERRCODE = '42501',
                          HINT = v_existing_tenant_id::text;
            END IF;

            INSERT INTO tenant (cloud_id, site_url, environment, status)
            VALUES (p_cloud_id, p_site_url, p_environment, 'active')
            ON CONFLICT (cloud_id, environment)
            DO UPDATE SET
                site_url = COALESCE(EXCLUDED.site_url, tenant.site_url),
                status = 'active',
                updated_at = now()
            RETURNING id INTO v_tenant_id;

            INSERT INTO tenant_installation (
                tenant_id, installation_id, product, api_base_url, status
            )
            VALUES (
                v_tenant_id, p_installation_id, v_product, p_api_base_url, 'active'
            )
            ON CONFLICT (installation_id)
            DO UPDATE SET
                product = CASE
                    WHEN EXCLUDED.product <> 'unknown' THEN EXCLUDED.product
                    ELSE tenant_installation.product
                END,
                api_base_url = COALESCE(EXCLUDED.api_base_url, tenant_installation.api_base_url),
                status = 'active',
                uninstalled_at = NULL,
                updated_at = now();

            RETURN v_tenant_id;
        END;
        $$;
        """
    )
    op.execute(
        "REVOKE ALL ON FUNCTION odin_provision_tenant(text, text, text, text, text, text) "
        "FROM PUBLIC;"
    )
    op.execute(
        "GRANT EXECUTE ON FUNCTION odin_provision_tenant(text, text, text, text, text, text) "
        "TO odin_app;"
    )

    # 6. Per-installation uninstall helper (SECURITY DEFINER, fixed search_path, tenant-checked).
    # Marks only the specified installation as uninstalled; flags tenant.status = 'pending_deletion'
    # ONLY when zero active installations remain for that site tenant.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION odin_mark_installation_uninstalled(
            p_tenant_id uuid,
            p_installation_id text
        ) RETURNS text
        LANGUAGE plpgsql
        SECURITY DEFINER
        SET search_path = public, pg_temp
        AS $$
        DECLARE
            v_ctx_tenant_id uuid;
            v_active_count integer;
            v_tenant_status text;
        BEGIN
            v_ctx_tenant_id := NULLIF(current_setting('odin.tenant_id', true), '')::uuid;
            IF v_ctx_tenant_id IS NULL OR v_ctx_tenant_id <> p_tenant_id THEN
                RAISE EXCEPTION 'tenant context mismatch for uninstall'
                    USING ERRCODE = '42501';
            END IF;

            UPDATE tenant_installation
            SET status = 'uninstalled',
                uninstalled_at = now(),
                updated_at = now()
            WHERE tenant_id = p_tenant_id
              AND installation_id = p_installation_id;

            IF NOT FOUND THEN
                RAISE EXCEPTION 'installation_id % not found for tenant', p_installation_id
                    USING ERRCODE = 'P0002';
            END IF;

            SELECT COUNT(*)
            INTO v_active_count
            FROM tenant_installation
            WHERE tenant_id = p_tenant_id
              AND status = 'active';

            IF v_active_count = 0 THEN
                UPDATE tenant
                SET status = 'pending_deletion',
                    updated_at = now()
                WHERE id = p_tenant_id;
                v_tenant_status := 'pending_deletion';
            ELSE
                SELECT status INTO v_tenant_status FROM tenant WHERE id = p_tenant_id;
            END IF;

            RETURN v_tenant_status;
        END;
        $$;
        """
    )
    op.execute(
        "REVOKE ALL ON FUNCTION odin_mark_installation_uninstalled(uuid, text) FROM PUBLIC;"
    )
    op.execute(
        "GRANT EXECUTE ON FUNCTION odin_mark_installation_uninstalled(uuid, text) TO odin_app;"
    )


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS odin_mark_installation_uninstalled(uuid, text);")
    op.execute(
        "DROP FUNCTION IF EXISTS odin_provision_tenant(text, text, text, text, text, text);"
    )
    op.execute("ALTER TABLE tenant DROP CONSTRAINT IF EXISTS ck_tenant_status;")
    op.execute("ALTER TABLE tenant ADD COLUMN IF NOT EXISTS installation_id text;")
    op.execute(
        """
        UPDATE tenant t
        SET installation_id = COALESCE(
            (SELECT ti.installation_id FROM tenant_installation ti
             WHERE ti.tenant_id = t.id ORDER BY ti.created_at ASC LIMIT 1),
            'unknown-' || t.id::text
        )
        WHERE t.installation_id IS NULL;
        """
    )
    op.execute("ALTER TABLE tenant ALTER COLUMN installation_id SET NOT NULL;")
    op.execute("ALTER TABLE tenant DROP CONSTRAINT IF EXISTS uq_tenant_site;")
    op.execute(
        "ALTER TABLE tenant ADD CONSTRAINT uq_tenant_identity "
        "UNIQUE (cloud_id, installation_id, environment);"
    )
    op.execute("DROP TABLE IF EXISTS tenant_installation CASCADE;")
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
    op.execute(
        "REVOKE ALL ON FUNCTION odin_provision_tenant(text, text, text, text) FROM PUBLIC;"
    )
    op.execute(
        "GRANT EXECUTE ON FUNCTION odin_provision_tenant(text, text, text, text) TO odin_app;"
    )
