"""Security tests for Step 2: cross-tenant event isolation, worker role, token hygiene."""

from uuid import UUID, uuid4

import httpx
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text

from services.api.atlassian import HttpAtlassianClient
from services.api.auth import JwksCache, get_db_engine, get_jwks_cache
from services.api.config import Settings, get_settings
from services.api.db import tenant_transaction
from services.api.main import app, get_atlassian_client
from services.api.worker import process_one_job
from tests.conftest import (
    APP_ID,
    JWKS_URL,
    TEST_DATABASE_URL,
    make_jwks_transport,
    unique_tenant_claims,
)
from tests.integration.test_connectors_sync import _jira_issue_payload, _make_fit_with_api_base


async def _noop_sleep(_d: float) -> None:
    return None


def test_tenant_a_event_cannot_mark_tenant_b_stale_and_tokens_never_stored(
    app_engine: Engine,
) -> None:
    """Tenant A's KAN-1 event never affects Tenant B's KAN-1; user tokens never appear in DB."""
    secret_user_token = "x-user-oauth-super-secret-value-987654321"

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/remotelink"):
            return httpx.Response(200, json=[])
        return httpx.Response(
            200,
            json=_jira_issue_payload(
                "KAN-1", summary="Shared key", updated="2026-12-09T05:00:00Z", page_id="0"
            )
            | {"fields": {"summary": "Shared key", "updated": "2026-12-09T05:00:00Z"}},
        )

    settings = Settings(
        database_url=TEST_DATABASE_URL,
        forge_app_id=APP_ID,
        forge_jwks_url=JWKS_URL,
        jwt_leeway_seconds=0,
        _env_file=None,
    )
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_jwks_cache] = lambda: JwksCache(transport=make_jwks_transport())
    app.dependency_overrides[get_db_engine] = lambda: app_engine
    app.dependency_overrides[get_atlassian_client] = lambda: HttpAtlassianClient(
        transport=httpx.MockTransport(handler), sleep_fn=_noop_sleep
    )

    try:
        client = TestClient(app)
        c_a, i_a = unique_tenant_claims("sec-evt-a")
        c_b, i_b = unique_tenant_claims("sec-evt-b")
        fit_a = _make_fit_with_api_base(c_a, i_a)
        fit_b = _make_fit_with_api_base(c_b, i_b)
        hdr_a = {"Authorization": f"Bearer {fit_a}", "x-forge-oauth-user": secret_user_token}
        hdr_b = {"Authorization": f"Bearer {fit_b}", "x-forge-oauth-user": secret_user_token}

        # Both tenants create & refresh KAN-1.
        chg_a = client.post(
            "/v1/changes",
            headers={**hdr_a, "Idempotency-Key": f"a-{uuid4().hex}"},
            json={"source_type": "jira_issue", "source_external_id": "KAN-1"},
        ).json()
        chg_b = client.post(
            "/v1/changes",
            headers={**hdr_b, "Idempotency-Key": f"b-{uuid4().hex}"},
            json={"source_type": "jira_issue", "source_external_id": "KAN-1"},
        ).json()
        assert (
            client.post(
                f"/v1/changes/{chg_a['id']}/sources/refresh",
                headers={**hdr_a, "Idempotency-Key": f"ra-{uuid4().hex}"},
            ).status_code
            == 200
        )
        assert (
            client.post(
                f"/v1/changes/{chg_b['id']}/sources/refresh",
                headers={**hdr_b, "Idempotency-Key": f"rb-{uuid4().hex}"},
            ).status_code
            == 200
        )

        # Tenant A receives a Jira update event for KAN-1.
        ev = {
            "eventId": f"ev-{uuid4().hex}",
            "eventType": "avi:jira:updated:issue",
            "timestamp": "1733720000000",
            "issue": {"id": "10001", "key": "KAN-1", "fields": {"updated": "2026-12-09T06:00:00Z"}},
        }
        assert (
            client.post(
                "/v1/events/forge", headers={"Authorization": f"Bearer {fit_a}"}, json=ev
            ).status_code
            == 202
        )

        while process_one_job(app_engine, "sec-worker"):
            pass

        # Tenant A is stale; Tenant B MUST remain fresh!
        a_status = client.get(f"/v1/changes/{chg_a['id']}", headers=hdr_a).json()["sync_status"]
        b_status = client.get(f"/v1/changes/{chg_b['id']}", headers=hdr_b).json()["sync_status"]
        assert a_status == "stale"
        assert b_status == "fresh"

        # Token must never appear in audit_event, event_inbox, job_queue, or connector_health.
        tenant_a = UUID(chg_a["tenant_id"])
        with tenant_transaction(app_engine, tenant_a) as conn:
            for query in (
                "SELECT payload::text FROM audit_event",
                "SELECT payload_ref::text FROM event_inbox",
                "SELECT payload::text FROM job_queue",
                "SELECT COALESCE(last_error, '') FROM connector_health",
            ):
                blobs = conn.execute(text(query)).scalars().all()
                for blob in blobs:
                    assert secret_user_token not in blob
    finally:
        app.dependency_overrides.clear()


def test_step2_tables_have_forced_rls_and_worker_role_is_odin_app(app_engine: Engine) -> None:
    """event_inbox, job_queue, connector_health have forced RLS; worker connects as odin_app."""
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

        tables = ["event_inbox", "job_queue", "connector_health"]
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
                {"tables": tables},
            )
            .mappings()
            .all()
        )
        by_name = {r["relname"]: r for r in rows}
        for tbl in tables:
            assert by_name[tbl]["relrowsecurity"] is True
            assert by_name[tbl]["relforcerowsecurity"] is True
            assert by_name[tbl]["owner"] != "odin_app"
