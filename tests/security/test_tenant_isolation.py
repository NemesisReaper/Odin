"""Security tests: RLS cross-tenant isolation, no-tenant fail-closed, forced RLS & role hygiene."""

from datetime import UTC, datetime
from uuid import UUID, uuid4

import pytest
from odin_evidence.audit import AuditWriter
from sqlalchemy import Engine, text
from sqlalchemy.exc import ProgrammingError

from services.api.db import provision_tenant, tenant_transaction
from tests.conftest import unique_tenant_claims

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


def _seed_all_tables(engine: Engine, tenant_id: UUID, marker: str) -> None:
    now = datetime.now(UTC)
    writer = AuditWriter()
    with tenant_transaction(engine, tenant_id) as conn:
        proj_id = conn.execute(
            text(
                "INSERT INTO project (tenant_id, source_type, external_id, key, name) "
                "VALUES (:t, 'jira_project', :ext, :key, :name) RETURNING id"
            ),
            {"t": tenant_id, "ext": f"proj-{marker}", "key": f"K{marker[:4]}", "name": marker},
        ).scalar_one()

        repo_id = conn.execute(
            text(
                "INSERT INTO repository "
                "(tenant_id, project_id, source_type, external_id, slug, name) "
                "VALUES (:t, :p, 'bitbucket_repo', :ext, :slug, :name) RETURNING id"
            ),
            {"t": tenant_id, "p": proj_id, "ext": f"repo-{marker}", "slug": marker, "name": marker},
        ).scalar_one()

        conn.execute(
            text(
                "INSERT INTO app_user (tenant_id, external_account_id, display_name) "
                "VALUES (:t, :ext, :name)"
            ),
            {"t": tenant_id, "ext": f"acct-{marker}", "name": marker},
        )

        change_id = conn.execute(
            text(
                "INSERT INTO change (tenant_id, project_id, repository_id, source_type, "
                "source_external_id, title, created_by) "
                "VALUES (:t, :p, :r, 'jira_issue', :ext, :title, :by) RETURNING id"
            ),
            {
                "t": tenant_id,
                "p": proj_id,
                "r": repo_id,
                "ext": f"KAN-{marker}",
                "title": marker,
                "by": f"acct-{marker}",
            },
        ).scalar_one()

        ev_id = conn.execute(
            text(
                "INSERT INTO evidence (tenant_id, project_id, source_type, source_external_id, "
                "content_hash, excerpt, observed_at, valid_from, evidence_type) "
                "VALUES (:t, :p, 'jira_issue', :ext, :h, :ex, :now, :now, 'direct_observation') "
                "RETURNING id"
            ),
            {
                "t": tenant_id,
                "p": proj_id,
                "ext": f"KAN-{marker}",
                "h": f"hash-{marker}",
                "ex": f"excerpt-{marker}",
                "now": now,
            },
        ).scalar_one()

        conn.execute(
            text(
                "INSERT INTO change_evidence (tenant_id, change_id, evidence_id) "
                "VALUES (:t, :c, :e)"
            ),
            {"t": tenant_id, "c": change_id, "e": ev_id},
        )

        writer.record(
            conn,
            tenant_id=tenant_id,
            actor_type="user",
            actor_id=f"acct-{marker}",
            action="test.seed",
            target_type="change",
            target_id=str(change_id),
            outcome="success",
            payload={"marker": marker},
        )

        task_id = conn.execute(
            text(
                "INSERT INTO task (tenant_id, change_id, task_type, status) "
                "VALUES (:t, :c, 'verify', 'pending') RETURNING id"
            ),
            {"t": tenant_id, "c": change_id},
        ).scalar_one()

        conn.execute(
            text(
                "INSERT INTO assessment (tenant_id, change_id, kind, summary) "
                "VALUES (:t, :c, 'risk', :s)"
            ),
            {"t": tenant_id, "c": change_id, "s": marker},
        )

        conn.execute(
            text(
                "INSERT INTO idempotency_key (tenant_id, key, request_fingerprint, "
                "response_status, response_body) "
                "VALUES (:t, :k, 'fp', 201, '{}'::jsonb)"
            ),
            {"t": tenant_id, "k": f"key-{marker}"},
        )

        conn.execute(
            text(
                "INSERT INTO run_provenance (tenant_id, agent_ref, task_id, model_id) "
                "VALUES (:t, :agent, :task_id, 'test-model')"
            ),
            {"t": tenant_id, "agent": f"agent-{marker}", "task_id": task_id},
        )


def test_cross_tenant_isolation_every_table(app_engine: Engine) -> None:
    """Group 1: With tenant A set, deliberately sloppy `SELECT *` sees ZERO rows of tenant B."""
    c_a, i_a = unique_tenant_claims("iso-a")
    c_b, i_b = unique_tenant_claims("iso-b")
    tenant_a = provision_tenant(
        app_engine, cloud_id=c_a, installation_id=i_a, site_url=None, environment="DEVELOPMENT"
    )
    tenant_b = provision_tenant(
        app_engine, cloud_id=c_b, installation_id=i_b, site_url=None, environment="DEVELOPMENT"
    )
    _seed_all_tables(app_engine, tenant_a, f"a-{uuid4().hex[:6]}")
    _seed_all_tables(app_engine, tenant_b, f"b-{uuid4().hex[:6]}")

    with tenant_transaction(app_engine, tenant_a) as conn:
        # `tenant` itself: only tenant A is visible.
        tenant_rows = conn.execute(text("SELECT id FROM tenant")).scalars().all()
        assert tenant_rows == [tenant_a]

        # Every tenant-owned table: sloppy `SELECT *` returns ONLY tenant A rows, NEVER tenant B.
        for table in TENANT_TABLES:
            rows = conn.execute(text(f"SELECT * FROM {table}")).mappings().all()  # noqa: S608
            assert len(rows) >= 1, f"expected seeded row for tenant A in {table}"
            assert all(r["tenant_id"] == tenant_a for r in rows), f"leak in {table}"
            assert not any(r["tenant_id"] == tenant_b for r in rows), f"tenant B leaked in {table}"


def test_no_tenant_set_reads_zero_and_writes_fail(app_engine: Engine) -> None:
    """Group 2: Without odin.tenant_id set, reads return 0 rows and writes fail."""
    c_x, i_x = unique_tenant_claims("notenant")
    tenant_x = provision_tenant(
        app_engine, cloud_id=c_x, installation_id=i_x, site_url=None, environment="DEVELOPMENT"
    )
    _seed_all_tables(app_engine, tenant_x, f"nt-{uuid4().hex[:6]}")

    with app_engine.begin() as conn:
        assert conn.execute(text("SELECT * FROM tenant")).all() == []
        for table in TENANT_TABLES:
            assert conn.execute(text(f"SELECT * FROM {table}")).all() == [], (  # noqa: S608
                f"expected 0 rows in {table} when no tenant is set"
            )

    with pytest.raises(ProgrammingError):
        with app_engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO change (tenant_id, source_type, source_external_id) "
                    "VALUES (:t, 'jira_issue', 'KAN-FAIL')"
                ),
                {"t": tenant_x},
            )


def test_rls_is_forced_and_api_role_is_least_privilege(app_engine: Engine) -> None:
    """Group 3: API connects as odin_app (no superuser, no BYPASSRLS, not owner); RLS forced."""
    with app_engine.connect() as conn:
        role = (
            conn.execute(
                text(
                    "SELECT current_user, r.rolsuper, r.rolbypassrls "
                    "FROM pg_roles r WHERE r.rolname = current_user"
                )
            )
            .mappings()
            .one()
        )
        assert role["current_user"] == "odin_app"
        assert role["rolsuper"] is False
        assert role["rolbypassrls"] is False

        all_tables = ("tenant", *TENANT_TABLES)
        rows = (
            conn.execute(
                text(
                    """
                    SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity,
                           pg_get_userbyid(c.relowner) AS owner
                    FROM pg_class c
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'public' AND c.relname = ANY(:tables)
                    """
                ),
                {"tables": list(all_tables)},
            )
            .mappings()
            .all()
        )
        by_name = {r["relname"]: r for r in rows}
        for table in all_tables:
            info = by_name[table]
            assert info["relrowsecurity"] is True, f"RLS not enabled on {table}"
            assert info["relforcerowsecurity"] is True, f"RLS not forced on {table}"
            assert info["owner"] != "odin_app", f"odin_app must not own {table}"
