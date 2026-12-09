"""Security & integration tests for Option A site-level tenancy (migration 0006_site_tenancy).

Covers all 8 required invariants:
  1. Jira + Confluence installations for the same site resolve to ONE tenant; both rows in
     `tenant_installation`.
  2. Confluence update event arriving under the Confluence installation marks Evidence stale
     and re-evaluates decisions of the tenant created via Jira (end-to-end through worker).
  3. Reinstall (new installation_id, same cloud_id) keeps the same tenant and audit chain.
  4. An installation_id linked to site A is rejected when presented with site B's cloud_id
     (stable `permission_denied` error + audited).
  5. Cross-site isolation and forced RLS on `tenant_installation`; `odin_app` cannot enumerate
     other tenants' installations or DELETE rows.
  6. Uninstalling one product leaves the tenant `active`; uninstalling the last active
     installation flags `tenant.status = 'pending_deletion'`.
  7. The `conftest` guard refuses to run against a non-test database name (`odin`, etc.).
  8. `SECURITY DEFINER` assertion: fixed `search_path` (`public, pg_temp`) and no `EXECUTE`
     for `PUBLIC` on `odin_provision_tenant` (and `odin_mark_installation_uninstalled`).
"""

import json
from datetime import UTC, datetime
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from odin_evidence.audit import AuditWriter, verify_chain
from sqlalchemy import Engine, text
from sqlalchemy.exc import ProgrammingError

from services.api.auth import JwksCache, get_db_engine, get_jwks_cache
from services.api.config import Settings, get_settings
from services.api.db import mark_installation_uninstalled, provision_tenant, tenant_transaction
from services.api.decisions import evaluate_decision, get_decision_detail, record_observation
from services.api.main import app
from services.api.worker import process_one_job
from tests.conftest import (
    APP_ID,
    JWKS_URL,
    TEST_DATABASE_URL,
    assert_test_database_name,
    make_fit_token,
    make_jwks_transport,
    unique_tenant_claims,
)


@pytest.fixture
def site_client(app_engine: Engine) -> TestClient:
    settings = Settings(
        database_url=TEST_DATABASE_URL,
        forge_app_id=APP_ID,
        forge_jwks_url=JWKS_URL,
        jwt_leeway_seconds=0,
        _env_file=None,
    )
    cache = JwksCache(transport=make_jwks_transport())
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_jwks_cache] = lambda: cache
    app.dependency_overrides[get_db_engine] = lambda: app_engine
    yield TestClient(app)
    app.dependency_overrides.clear()


def test_jira_and_confluence_installations_resolve_to_one_site_tenant(
    site_client: TestClient, app_engine: Engine
) -> None:
    """1. Jira and Confluence installations for the same site resolve to ONE tenant."""
    cloud_id = f"cloud-site-{uuid4().hex[:12]}"
    jira_inst = f"ari:cloud:ecosystem::installation/jira-{uuid4().hex[:10]}"
    conf_inst = f"ari:cloud:ecosystem::installation/conf-{uuid4().hex[:10]}"

    jira_fit = make_fit_token(
        cloud_id=cloud_id,
        installation_id=jira_inst,
        site_url="https://odin-site.atlassian.net",
        module_type="jira:issuePanel",
        module_key="jira-issue-panel",
        api_base_url=f"https://api.atlassian.com/ex/jira/{cloud_id}",
    )
    conf_fit = make_fit_token(
        cloud_id=cloud_id,
        installation_id=conf_inst,
        site_url="https://odin-site.atlassian.net",
        module_type="trigger",
        module_key="odin-confluence-events",
        api_base_url=f"https://api.atlassian.com/ex/confluence/{cloud_id}",
    )

    r_jira = site_client.get("/v1/whoami", headers={"Authorization": f"Bearer {jira_fit}"})
    assert r_jira.status_code == 200, r_jira.text
    r_conf = site_client.get("/v1/whoami", headers={"Authorization": f"Bearer {conf_fit}"})
    assert r_conf.status_code == 200, r_conf.text

    tid_jira = UUID(r_jira.json()["tenant"]["id"])
    tid_conf = UUID(r_conf.json()["tenant"]["id"])
    assert tid_jira == tid_conf

    with tenant_transaction(app_engine, tid_jira) as conn:
        rows = (
            conn.execute(
                text(
                    "SELECT installation_id, product, status FROM tenant_installation "
                    "ORDER BY product ASC"
                )
            )
            .mappings()
            .all()
        )
    assert len(rows) == 2
    by_inst = {r["installation_id"]: r for r in rows}
    assert by_inst[jira_inst]["product"] == "jira"
    assert by_inst[jira_inst]["status"] == "active"
    assert by_inst[conf_inst]["product"] == "confluence"
    assert by_inst[conf_inst]["status"] == "active"


def test_confluence_event_under_confluence_installation_marks_jira_tenant_stale_and_reevaluates(
    site_client: TestClient, app_engine: Engine
) -> None:
    """2. Confluence event under Confluence installation cascades to Jira-created tenant."""
    cloud_id = f"cloud-e2e-{uuid4().hex[:12]}"
    jira_inst = f"ari:cloud:ecosystem::installation/jira-e2e-{uuid4().hex[:8]}"
    conf_inst = f"ari:cloud:ecosystem::installation/conf-e2e-{uuid4().hex[:8]}"
    page_id = f"page-{uuid4().hex[:8]}"

    jira_fit = make_fit_token(
        cloud_id=cloud_id,
        installation_id=jira_inst,
        module_type="jira:issuePanel",
        module_key="jira-issue-panel",
        api_base_url=f"https://api.atlassian.com/ex/jira/{cloud_id}",
    )
    conf_fit = make_fit_token(
        cloud_id=cloud_id,
        installation_id=conf_inst,
        principal=None,
        module_type="trigger",
        module_key="odin-confluence-events",
        api_base_url=f"https://api.atlassian.com/ex/confluence/{cloud_id}",
    )

    # Create Change via Jira installation.
    r_chg = site_client.post(
        "/v1/changes",
        headers={
            "Authorization": f"Bearer {jira_fit}",
            "Idempotency-Key": f"site-e2e-chg-{uuid4().hex}",
        },
        json={"source_type": "jira_issue", "source_external_id": "KAN-1"},
    )
    assert r_chg.status_code in (200, 201), r_chg.text
    tenant_id = UUID(r_chg.json()["tenant_id"])
    change_id = UUID(r_chg.json()["id"])

    # Seed fresh Confluence Evidence + observation + Go decision on that Change.
    now = datetime.now(UTC)
    with tenant_transaction(app_engine, tenant_id) as conn:
        ev_id = conn.execute(
            text(
                """
                INSERT INTO evidence (
                    tenant_id, source_type, source_external_id, source_version,
                    content_hash, excerpt, observed_at, valid_from, evidence_type,
                    confidence, provenance, access_scope, last_verified_at, sync_status
                ) VALUES (
                    :t, 'confluence_page', :pid, '1', 'sha256:v1', 'Auth architecture v1',
                    :now, :now, 'direct_observation', 1.0, '{}'::jsonb, 'tenant', :now, 'fresh'
                ) RETURNING id
                """
            ),
            {"t": tenant_id, "pid": page_id, "now": now},
        ).scalar_one()
        conn.execute(
            text(
                "INSERT INTO change_evidence (tenant_id, change_id, evidence_id) "
                "VALUES (:t, :c, :e)"
            ),
            {"t": tenant_id, "c": change_id, "e": ev_id},
        )
        record_observation(
            conn,
            tenant_id=tenant_id,
            source_type="confluence_page",
            source_external_id=page_id,
            obs_key="source_version",
            observed_value={"source_version": "1", "content_hash": "sha256:v1"},
            source_origin="refresh",
            source_version="1",
            evidence_ids=[UUID(str(ev_id))],
            observed_at=now,
            recorded_by="test-site-tenancy",
        )
        dec_id = conn.execute(
            text(
                """
                INSERT INTO decision (
                    tenant_id, change_id, version, verdict, rationale,
                    decided_by, decided_at, valid_from, status
                ) VALUES (
                    :t, :c, 1, 'go', 'Approve rollout', '557058:test-user', :now, :now, 'current'
                ) RETURNING id
                """
            ),
            {"t": tenant_id, "c": change_id, "now": now},
        ).scalar_one()
        conn.execute(
            text(
                "INSERT INTO decision_condition "
                "(tenant_id, decision_id, key, type, params, required, baseline) "
                "VALUES (:t, :did, 'arch_doc', 'source_version_unchanged', "
                "CAST(:p AS jsonb), true, CAST(:b AS jsonb))"
            ),
            {
                "t": tenant_id,
                "did": dec_id,
                "p": json.dumps({"source_type": "confluence_page", "source_external_id": page_id}),
                "b": json.dumps({"source_version": "1", "content_hash": "sha256:v1"}),
            },
        )
        init_eval = evaluate_decision(
            conn, tenant_id=tenant_id, decision_id=UUID(str(dec_id)), trigger_source="manual"
        )
        assert init_eval["validity"] == "valid"

    # Confluence update event arrives under the DIFFERENT Confluence installation_id!
    r_ev = site_client.post(
        "/v1/events/forge",
        headers={"Authorization": f"Bearer {conf_fit}"},
        json={
            "eventId": f"conf-evt-{uuid4().hex}",
            "eventType": "avi:confluence:updated:page",
            "eventCreatedDate": datetime.now(UTC).isoformat(),
            "content": {"id": page_id, "version": {"number": 2}},
        },
    )
    assert r_ev.status_code == 202, r_ev.text

    # Process worker queue under odin_app.
    while process_one_job(app_engine, "site-tenancy-worker"):
        pass

    # Verify Evidence is marked stale and Decision flipped valid -> invalid on the Jira tenant!
    with tenant_transaction(app_engine, tenant_id) as conn:
        ev_status = conn.execute(
            text("SELECT sync_status FROM evidence WHERE id = :id"),
            {"id": ev_id},
        ).scalar_one()
        assert ev_status == "stale"

        detail = get_decision_detail(conn, UUID(str(dec_id)))
        assert detail["validity"] == "invalid"
        assert detail["verdict"] == "go"  # System never alters human verdict.


def test_reinstall_keeps_same_tenant_and_audit_chain(app_engine: Engine) -> None:
    """3. Reinstall (new installation_id, same cloud_id) keeps the same tenant and audit chain."""
    cloud_id = f"cloud-reinst-{uuid4().hex[:12]}"
    inst_v1 = f"ari:cloud:ecosystem::installation/v1-{uuid4().hex[:8]}"
    inst_v2 = f"ari:cloud:ecosystem::installation/v2-{uuid4().hex[:8]}"
    writer = AuditWriter()

    t1 = provision_tenant(
        app_engine,
        cloud_id=cloud_id,
        installation_id=inst_v1,
        site_url="https://reinst.atlassian.net",
        environment="DEVELOPMENT",
        product="jira",
    )
    with tenant_transaction(app_engine, t1) as conn:
        e1 = writer.record(
            conn,
            tenant_id=t1,
            actor_type="user",
            actor_id="557058:u1",
            action="test.before_reinstall",
            target_type="tenant",
            target_id=str(t1),
            outcome="success",
        )
        status_after_uninstall = mark_installation_uninstalled(
            conn, tenant_id=t1, installation_id=inst_v1
        )
        assert status_after_uninstall == "pending_deletion"

    # Reinstall on same site with brand-new installation_id.
    t2 = provision_tenant(
        app_engine,
        cloud_id=cloud_id,
        installation_id=inst_v2,
        site_url="https://reinst.atlassian.net",
        environment="DEVELOPMENT",
        product="jira",
    )
    assert t2 == t1

    with tenant_transaction(app_engine, t2) as conn:
        t_status = conn.execute(
            text("SELECT status FROM tenant WHERE id = :id"), {"id": t2}
        ).scalar_one()
        assert t_status == "active"
        e2 = writer.record(
            conn,
            tenant_id=t2,
            actor_type="user",
            actor_id="557058:u1",
            action="test.after_reinstall",
            target_type="tenant",
            target_id=str(t2),
            outcome="success",
        )
        assert e2.seq == e1.seq + 1
        assert verify_chain(conn, t2).ok is True


def test_installation_id_bound_to_site_a_rejected_for_site_b_and_audited(
    site_client: TestClient, app_engine: Engine
) -> None:
    """4. An installation_id linked to site A is rejected when presented with site B's cloud_id."""
    cloud_a, shared_inst = unique_tenant_claims("site-a")
    cloud_b = f"cloud-site-b-{uuid4().hex[:12]}"

    fit_a = make_fit_token(cloud_id=cloud_a, installation_id=shared_inst)
    r_a = site_client.get("/v1/whoami", headers={"Authorization": f"Bearer {fit_a}"})
    assert r_a.status_code == 200, r_a.text
    tenant_a = UUID(r_a.json()["tenant"]["id"])

    # Present the same installation_id under site B's cloud_id.
    fit_b = make_fit_token(cloud_id=cloud_b, installation_id=shared_inst)
    r_b = site_client.get("/v1/whoami", headers={"Authorization": f"Bearer {fit_b}"})
    assert r_b.status_code == 403
    body = r_b.json()
    assert body["error"]["code"] == "permission_denied"
    # Must NOT leak site A's tenant UUID in the error response.
    assert str(tenant_a) not in r_b.text

    # Denied attempt must be audited on the owning tenant's chain.
    with tenant_transaction(app_engine, tenant_a) as conn:
        audit_row = (
            conn.execute(
                text(
                    "SELECT action, outcome, target_id, payload FROM audit_event "
                    "WHERE action = 'auth.installation_tenant_mismatch' "
                    "ORDER BY seq DESC LIMIT 1"
                )
            )
            .mappings()
            .first()
        )
        assert audit_row is not None
        assert audit_row["outcome"] == "denied"
        assert audit_row["target_id"] == shared_inst
        assert audit_row["payload"]["claimed_cloud_id"] == cloud_b
        assert verify_chain(conn, tenant_a).ok is True


def test_cross_site_isolation_and_forced_rls_on_tenant_installation(app_engine: Engine) -> None:
    """5. Cross-site isolation & forced RLS on tenant_installation; no enumeration or DELETE."""
    c_a, i_a = unique_tenant_claims("rls-inst-a")
    c_b, i_b = unique_tenant_claims("rls-inst-b")
    t_a = provision_tenant(
        app_engine, cloud_id=c_a, installation_id=i_a, site_url=None, environment="DEVELOPMENT"
    )
    t_b = provision_tenant(
        app_engine, cloud_id=c_b, installation_id=i_b, site_url=None, environment="DEVELOPMENT"
    )
    assert t_a != t_b

    # RLS metadata check on tenant_installation.
    with app_engine.connect() as conn:
        meta = (
            conn.execute(
                text(
                    "SELECT c.relrowsecurity, c.relforcerowsecurity, "
                    "pg_get_userbyid(c.relowner) AS owner "
                    "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                    "WHERE n.nspname = 'public' AND c.relname = 'tenant_installation'"
                )
            )
            .mappings()
            .one()
        )
        assert meta["relrowsecurity"] is True
        assert meta["relforcerowsecurity"] is True
        assert meta["owner"] != "odin_app"

    # Without tenant context, odin_app sees ZERO installations.
    with app_engine.begin() as conn:
        assert conn.execute(text("SELECT * FROM tenant_installation")).all() == []

    # Under tenant A, odin_app sees ONLY tenant A's installation, never tenant B's.
    with tenant_transaction(app_engine, t_a) as conn:
        rows = conn.execute(text("SELECT * FROM tenant_installation")).mappings().all()
        assert len(rows) == 1
        assert rows[0]["tenant_id"] == t_a
        assert rows[0]["installation_id"] == i_a

    # DELETE on tenant_installation is denied for odin_app.
    with pytest.raises(ProgrammingError):
        with tenant_transaction(app_engine, t_a) as conn:
            conn.execute(
                text("DELETE FROM tenant_installation WHERE installation_id = :i"),
                {"i": i_a},
            )


def test_per_installation_uninstall_lifecycle(app_engine: Engine) -> None:
    """6. Uninstalling one product leaves tenant active; uninstalling the last flags it."""
    cloud_id = f"cloud-life-{uuid4().hex[:12]}"
    jira_inst = f"ari:cloud:ecosystem::installation/life-jira-{uuid4().hex[:8]}"
    conf_inst = f"ari:cloud:ecosystem::installation/life-conf-{uuid4().hex[:8]}"

    tid = provision_tenant(
        app_engine,
        cloud_id=cloud_id,
        installation_id=jira_inst,
        site_url=None,
        environment="DEVELOPMENT",
        product="jira",
    )
    tid2 = provision_tenant(
        app_engine,
        cloud_id=cloud_id,
        installation_id=conf_inst,
        site_url=None,
        environment="DEVELOPMENT",
        product="confluence",
    )
    assert tid == tid2

    with tenant_transaction(app_engine, tid) as conn:
        # Uninstall Confluence only -> tenant remains active!
        s1 = mark_installation_uninstalled(conn, tenant_id=tid, installation_id=conf_inst)
        assert s1 == "active"
        t_status_1 = conn.execute(
            text("SELECT status FROM tenant WHERE id = :id"), {"id": tid}
        ).scalar_one()
        assert t_status_1 == "active"

        # Uninstall Jira (last active installation) -> tenant flagged pending_deletion!
        s2 = mark_installation_uninstalled(conn, tenant_id=tid, installation_id=jira_inst)
        assert s2 == "pending_deletion"
        t_status_2 = conn.execute(
            text("SELECT status FROM tenant WHERE id = :id"), {"id": tid}
        ).scalar_one()
        assert t_status_2 == "pending_deletion"


def test_conftest_guard_refuses_non_test_database() -> None:
    """7. The conftest guard refuses to run against a non-test database name."""
    assert (
        assert_test_database_name("postgresql+psycopg://odin_app:pw@localhost:5432/odin_test")
        == "odin_test"
    )
    for bad_url in (
        "postgresql+psycopg://odin_app:pw@localhost:5432/odin",
        "postgresql+psycopg://odin:pw@localhost:5432/postgres",
        "postgresql+psycopg://odin_app:pw@localhost:5432/odin_prod",
    ):
        with pytest.raises(RuntimeError, match="Refusing to run tests against non-test database"):
            assert_test_database_name(bad_url)


def test_security_definer_functions_have_fixed_search_path_and_no_public_execute(
    owner_engine: Engine,
) -> None:
    """8. SECURITY DEFINER assertion: fixed search_path and no EXECUTE for PUBLIC."""
    with owner_engine.connect() as conn:
        for func_name in ("odin_provision_tenant", "odin_mark_installation_uninstalled"):
            row = (
                conn.execute(
                    text(
                        """
                        SELECT p.oid, p.proname, p.prosecdef, p.proconfig,
                               has_function_privilege('public', p.oid, 'EXECUTE') AS public_exec,
                               has_function_privilege('odin_app', p.oid, 'EXECUTE') AS app_exec
                        FROM pg_proc p
                        JOIN pg_namespace n ON n.oid = p.pronamespace
                        WHERE n.nspname = 'public' AND p.proname = :name
                        """
                    ),
                    {"name": func_name},
                )
                .mappings()
                .one()
            )
            assert row["prosecdef"] is True, f"{func_name} must be SECURITY DEFINER"
            proconfig = list(row["proconfig"] or [])
            assert any(
                c.replace(" ", "").lower() == "search_path=public,pg_temp" for c in proconfig
            ), f"{func_name} missing fixed search_path=public,pg_temp: {proconfig}"
            assert row["public_exec"] is False, f"PUBLIC must NOT have EXECUTE on {func_name}"
            assert row["app_exec"] is True, f"odin_app must have EXECUTE on {func_name}"
