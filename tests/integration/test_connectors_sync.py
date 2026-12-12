"""Integration tests: Step 2 connectors, Evidence refresh, events, worker, freshness."""

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text

from services.api.atlassian import HttpAtlassianClient
from services.api.auth import JwksCache, get_db_engine, get_jwks_cache
from services.api.config import Settings, get_settings
from services.api.db import tenant_transaction
from services.api.main import app, get_atlassian_client
from services.api.worker import process_one_job, reconcile_freshness_once
from tests.conftest import (
    APP_ID,
    JWKS_URL,
    TEST_DATABASE_URL,
    make_jwks_transport,
    unique_tenant_claims,
)


def _make_fit_with_api_base(cloud_id: str, installation_id: str) -> str:
    """Extend standard test FIT with app.apiBaseUrl for Atlassian client routing."""
    import time

    import jwt

    from tests.conftest import KID, SIGNING_KEY

    now = int(time.time())
    claims = {
        "app": {
            "id": APP_ID,
            "appVersion": "4.0.0",
            "installationId": installation_id,
            "apiBaseUrl": f"https://api.atlassian.com/ex/jira/{cloud_id}",
            "installation": {
                "id": installation_id,
                "contexts": [
                    {
                        "name": "jira",
                        "apiBaseUrl": f"https://api.atlassian.com/ex/jira/{cloud_id}",
                        "cloudId": cloud_id,
                    },
                    {
                        "name": "confluence",
                        "apiBaseUrl": f"https://api.atlassian.com/ex/confluence/{cloud_id}",
                        "cloudId": cloud_id,
                    },
                ],
            },
            "environment": {"type": "DEVELOPMENT", "id": f"ari:cloud:ecosystem::env/{uuid4()}"},
            "module": {"type": "jira:issuePanel", "key": "jira-issue-panel"},
        },
        "context": {"cloudId": cloud_id, "siteUrl": "https://odin-labs.atlassian.net"},
        "principal": "557058:connector-tester",
        "aud": APP_ID,
        "iss": "forge/invocation-token",
        "iat": now,
        "nbf": now,
        "exp": now + 60,
        "jti": str(uuid4()),
    }
    return jwt.encode(claims, SIGNING_KEY, algorithm="RS256", headers={"kid": KID})


async def _noop_sleep(_delay: float) -> None:
    return None


@pytest.fixture
def connector_client_factory(app_engine: Engine) -> Iterator:
    def _build(mock_handler) -> TestClient:
        settings = Settings(
            database_url=TEST_DATABASE_URL,
            forge_app_id=APP_ID,
            forge_jwks_url=JWKS_URL,
            jwt_leeway_seconds=0,
            _env_file=None,
        )
        cache = JwksCache(transport=make_jwks_transport())
        atl_client = HttpAtlassianClient(
            transport=httpx.MockTransport(mock_handler),
            sleep_fn=_noop_sleep,
        )
        app.dependency_overrides[get_settings] = lambda: settings
        app.dependency_overrides[get_jwks_cache] = lambda: cache
        app.dependency_overrides[get_db_engine] = lambda: app_engine
        app.dependency_overrides[get_atlassian_client] = lambda: atl_client
        return TestClient(app)

    try:
        yield _build
    finally:
        app.dependency_overrides.clear()


def _jira_issue_payload(key: str, *, summary: str, updated: str, page_id: str) -> dict:
    return {
        "id": "10001",
        "key": key,
        "fields": {
            "summary": summary,
            "updated": updated,
            "status": {"name": "In Progress"},
            "labels": ["auth"],
            "description": {
                "type": "doc",
                "version": 1,
                "content": [
                    {
                        "type": "paragraph",
                        "content": [
                            {"type": "text", "text": "See architecture: "},
                            {
                                "type": "inlineCard",
                                "attrs": {
                                    "url": f"https://odin-labs.atlassian.net/wiki/spaces/ODIN/pages/{page_id}/Auth"
                                },
                            },
                        ],
                    }
                ],
            },
            "comment": {"comments": []},
            "issuelinks": [],
        },
    }


def _confluence_page_payload(page_id: str, *, title: str, version: int, text_body: str) -> dict:
    return {
        "id": page_id,
        "title": title,
        "version": {"number": version, "createdAt": "2026-12-09T10:00:00Z"},
        "_links": {"webui": f"/spaces/ODIN/pages/{page_id}"},
        "body": {
            "atlas_doc_format": {
                "value": (
                    '{"type":"doc","version":1,"content":[{"type":"paragraph",'
                    f'"content":[{{"type":"text","text":"{text_body}"}}]}}]}}'
                )
            }
        },
    }


def test_refresh_versioning_idempotency_and_retrieval_access(
    connector_client_factory, app_engine: Engine
) -> None:
    """Refresh creates evidence once; same version is a no-op; changed version expires old;
    retrieval-time access check withholds excerpts when caller loses access."""
    state = {
        "jira_updated": "2026-12-09T01:00:00.000+0000",
        "jira_summary": "Rollout v1",
        "deny": False,
    }

    def handler(request: httpx.Request) -> httpx.Response:
        if state["deny"]:
            return httpx.Response(403, json={"message": "forbidden"})
        path = request.url.path
        if path.endswith("/rest/api/3/issue/KAN-1"):
            return httpx.Response(
                200,
                json=_jira_issue_payload(
                    "KAN-1",
                    summary=state["jira_summary"],
                    updated=state["jira_updated"],
                    page_id="55501",
                ),
            )
        if path.endswith("/rest/api/3/issue/KAN-1/remotelink"):
            return httpx.Response(200, json=[])
        if path.endswith("/wiki/api/v2/pages/55501"):
            return httpx.Response(
                200,
                json=_confluence_page_payload(
                    "55501",
                    title="Auth Service Architecture",
                    version=1,
                    text_body="Token refresh spec.",
                ),
            )
        return httpx.Response(404)

    client = connector_client_factory(handler)
    cloud_id, inst_id = unique_tenant_claims("refresh-ver")
    fit = _make_fit_with_api_base(cloud_id, inst_id)
    base_headers = {"Authorization": f"Bearer {fit}", "x-forge-oauth-user": "user-oauth-tok-1"}

    chg = client.post(
        "/v1/changes",
        headers={**base_headers, "Idempotency-Key": f"c-{uuid4().hex}"},
        json={"source_type": "jira_issue", "source_external_id": "KAN-1"},
    ).json()
    change_id = chg["id"]
    tenant_id = UUID(chg["tenant_id"])
    assert chg["source_verified"] is False

    # 1. First refresh -> creates Jira + Confluence Evidence, sets source_verified=True + title.
    r1 = client.post(
        f"/v1/changes/{change_id}/sources/refresh",
        headers={**base_headers, "Idempotency-Key": f"ref1-{uuid4().hex}"},
    )
    assert r1.status_code == 200, r1.text
    b1 = r1.json()
    assert b1["change"]["source_verified"] is True
    assert b1["change"]["title"] == "Rollout v1"
    assert b1["evidence_created"] == 2
    assert b1["linked_confluence_pages_fetched"] == 1

    # 2. Second refresh (new Idempotency-Key, SAME version) -> no duplicates!
    r2 = client.post(
        f"/v1/changes/{change_id}/sources/refresh",
        headers={**base_headers, "Idempotency-Key": f"ref2-{uuid4().hex}"},
    )
    assert r2.status_code == 200
    assert r2.json()["evidence_created"] == 0
    assert r2.json()["evidence_unchanged"] == 2

    # 3. Third refresh with CHANGED Jira version -> creates 1 new Evidence, expires old!
    state["jira_updated"] = "2026-12-09T02:00:00.000+0000"
    state["jira_summary"] = "Rollout v2"
    r3 = client.post(
        f"/v1/changes/{change_id}/sources/refresh",
        headers={**base_headers, "Idempotency-Key": f"ref3-{uuid4().hex}"},
    )
    assert r3.status_code == 200
    assert r3.json()["evidence_created"] == 1
    assert r3.json()["evidence_unchanged"] == 1
    assert r3.json()["change"]["title"] == "Rollout v2"

    with tenant_transaction(app_engine, tenant_id) as conn:
        expired = conn.execute(
            text(
                "SELECT COUNT(*) FROM evidence "
                "WHERE source_type = 'jira_issue' AND valid_until IS NOT NULL"
            )
        ).scalar_one()
        active = conn.execute(
            text("SELECT COUNT(*) FROM evidence WHERE valid_until IS NULL")
        ).scalar_one()
        assert expired == 1
        assert active == 2

    # 4. Retrieval-time access re-check: allowed -> excerpt present; denied -> excerpt withheld.
    ev_ok = client.get(f"/v1/changes/{change_id}/evidence", headers=base_headers)
    assert ev_ok.status_code == 200
    items_ok = ev_ok.json()["items"]
    assert all(item["access_verified"] is True and item["excerpt"] for item in items_ok)

    state["deny"] = True
    ev_denied = client.get(f"/v1/changes/{change_id}/evidence", headers=base_headers)
    assert ev_denied.status_code == 200
    assert all(
        item["access_verified"] is False and item["excerpt"] is None
        for item in ev_denied.json()["items"]
    )


def test_refresh_403_permission_denied_and_429_retry_then_succeed(
    connector_client_factory,
) -> None:
    """403 leaves source_verified=False with permission_denied; 429 retries then succeeds."""
    calls = {"n": 0, "mode": "403"}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["mode"] == "403":
            return httpx.Response(403, json={"errorMessages": ["Forbidden"]})
        if calls["mode"] == "429_then_ok" and calls["n"] == 1:
            return httpx.Response(429, headers={"Retry-After": "0"})
        if request.url.path.endswith("/remotelink"):
            return httpx.Response(200, json=[])
        return httpx.Response(
            200,
            json=_jira_issue_payload(
                "KAN-2", summary="Rate limit test", updated="2026-12-09T03:00:00Z", page_id="0"
            )
            | {"fields": {"summary": "Rate limit test", "updated": "2026-12-09T03:00:00Z"}},
        )

    client = connector_client_factory(handler)
    cloud_id, inst_id = unique_tenant_claims("err-retry")
    fit = _make_fit_with_api_base(cloud_id, inst_id)
    headers = {"Authorization": f"Bearer {fit}", "x-forge-oauth-user": "user-tok-2"}

    chg_id = client.post(
        "/v1/changes",
        headers={**headers, "Idempotency-Key": f"c-{uuid4().hex}"},
        json={"source_type": "jira_issue", "source_external_id": "KAN-2"},
    ).json()["id"]

    # 403 -> permission_denied and source_verified stays False.
    denied = client.post(
        f"/v1/changes/{chg_id}/sources/refresh",
        headers={**headers, "Idempotency-Key": f"d-{uuid4().hex}"},
    )
    assert denied.status_code == 403
    assert denied.json()["error"]["code"] == "permission_denied"
    assert client.get(f"/v1/changes/{chg_id}", headers=headers).json()["source_verified"] is False

    # 429 on attempt 1 -> retries and succeeds on attempt 2.
    calls["n"] = 0
    calls["mode"] = "429_then_ok"
    ok = client.post(
        f"/v1/changes/{chg_id}/sources/refresh",
        headers={**headers, "Idempotency-Key": f"ok-{uuid4().hex}"},
    )
    assert ok.status_code == 200
    assert ok.json()["change"]["source_verified"] is True
    assert calls["n"] >= 2


def test_events_dedupe_stale_cascade_dead_letter_and_reconcile(
    connector_client_factory, app_engine: Engine
) -> None:
    """Event redelivery processed once; stale cascades from Confluence page to Change;
    failing job retries then dead-letters; reconcile marks aged fresh items unknown."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/rest/api/3/issue/KAN-3"):
            return httpx.Response(
                200,
                json=_jira_issue_payload(
                    "KAN-3", summary="Cascade test", updated="2026-12-09T04:00:00Z", page_id="77701"
                ),
            )
        if request.url.path.endswith("/remotelink"):
            return httpx.Response(200, json=[])
        if request.url.path.endswith("/wiki/api/v2/pages/77701"):
            return httpx.Response(
                200,
                json=_confluence_page_payload(
                    "77701", title="Decision: Go", version=2, text_body="Approved rollout."
                ),
            )
        return httpx.Response(404)

    client = connector_client_factory(handler)
    cloud_id, inst_id = unique_tenant_claims("events-worker")
    fit = _make_fit_with_api_base(cloud_id, inst_id)
    headers = {"Authorization": f"Bearer {fit}", "x-forge-oauth-user": "user-tok-3"}

    chg = client.post(
        "/v1/changes",
        headers={**headers, "Idempotency-Key": f"c-{uuid4().hex}"},
        json={"source_type": "jira_issue", "source_external_id": "KAN-3"},
    ).json()
    change_id = chg["id"]
    tenant_id = UUID(chg["tenant_id"])

    assert (
        client.post(
            f"/v1/changes/{change_id}/sources/refresh",
            headers={**headers, "Idempotency-Key": f"r-{uuid4().hex}"},
        ).status_code
        == 200
    )

    # Deliver Confluence page-updated event TWICE (redelivery must dedupe!).
    ev_payload = {
        "eventId": f"ev-{uuid4().hex}",
        "eventType": "avi:confluence:updated:page",
        "eventCreatedDate": "2026-12-09T04:05:00Z",
        "content": {"id": "77701", "version": {"number": 3}},
    }
    fit_hdr = {"Authorization": f"Bearer {fit}"}
    e1 = client.post("/v1/events/forge", headers=fit_hdr, json=ev_payload)
    e2 = client.post("/v1/events/forge", headers=fit_hdr, json=ev_payload)
    assert e1.status_code == 202 and e1.json()["status"] == "enqueued"
    assert e2.status_code == 200 and e2.json()["status"] == "duplicate"

    # Drain queue with worker -> Confluence evidence AND linked Change become stale!
    while process_one_job(app_engine, "test-worker"):
        pass

    chg_after = client.get(f"/v1/changes/{change_id}", headers=headers).json()
    assert chg_after["sync_status"] == "stale"
    assert chg_after["stale_reason"] == "source_event:avi:confluence:updated:page"
    assert chg_after["stale_since"] is not None

    # Queue retry then dead-letter on failing handler.
    with tenant_transaction(app_engine, tenant_id) as conn:
        dl_job_id = conn.execute(
            text(
                "INSERT INTO job_queue (tenant_id, job_type, status, payload, max_attempts) "
                "VALUES (:t, 'process_source_event', 'queued', '{}'::jsonb, 2) RETURNING id"
            ),
            {"t": tenant_id},
        ).scalar_one()

    def always_fail(*_args):
        raise RuntimeError("boom-secret-Bearer tok999")

    assert process_one_job(app_engine, "test-worker", handler=always_fail, retry_base_seconds=0.0)
    assert process_one_job(app_engine, "test-worker", handler=always_fail, retry_base_seconds=0.0)
    with tenant_transaction(app_engine, tenant_id) as conn:
        row = (
            conn.execute(
                text("SELECT status, attempts, last_error FROM job_queue WHERE id = :id"),
                {"id": dl_job_id},
            )
            .mappings()
            .one()
        )
        assert row["status"] == "dead_letter"
        assert row["attempts"] == 2
        assert "tok999" not in (row["last_error"] or "")

    # Freshness reconcile: aged fresh Evidence -> unknown; unknown stays unknown!
    old_ts = datetime.now(UTC) - timedelta(hours=3)
    with tenant_transaction(app_engine, tenant_id) as conn:
        conn.execute(
            text("UPDATE evidence SET last_verified_at = :old WHERE sync_status = 'fresh'"),
            {"old": old_ts},
        )
    reconcile_freshness_once(app_engine, stale_after_seconds=3600)

    sync = client.get("/v1/sync/status", headers=headers).json()
    assert sync["evidence"]["stale"] == 1
    assert sync["evidence"]["unknown"] == 1
    assert sync["evidence"]["fresh"] == 0
    assert sync["changes"]["stale"] == 1
    assert len(sync["connectors"]) >= 2

    # Second reconcile leaves unknown as unknown (never assumed fresh).
    reconcile_freshness_once(app_engine, stale_after_seconds=3600)
    sync2 = client.get("/v1/sync/status", headers=headers).json()
    assert sync2["evidence"]["unknown"] == 1
    assert sync2["evidence"]["fresh"] == 0


def test_sync_status_change_id_reconciles_with_change_evidence_count(
    app_engine: Engine,
) -> None:
    """Sync Health with `?change_id=` matches listed Change evidence; omitted sums tenant-wide."""
    from datetime import UTC, datetime

    from services.api.db import provision_tenant, tenant_transaction
    from services.api.sync_service import get_sync_status

    cloud_id, inst_id = unique_tenant_claims("sync-reconcile")
    tid = provision_tenant(
        app_engine,
        cloud_id=cloud_id,
        installation_id=inst_id,
        site_url="https://sync-reconcile.atlassian.net",
        environment="DEVELOPMENT",
        product="jira",
    )
    now = datetime.now(UTC)
    with tenant_transaction(app_engine, tid) as conn:
        chg1 = conn.execute(
            text(
                "INSERT INTO change (tenant_id, source_type, source_external_id, sync_status) "
                "VALUES (:t, 'jira_issue', 'KAN-1', 'fresh') RETURNING id"
            ),
            {"t": tid},
        ).scalar_one()
        chg2 = conn.execute(
            text(
                "INSERT INTO change (tenant_id, source_type, source_external_id, sync_status) "
                "VALUES (:t, 'jira_issue', 'SAMPLE-1', 'unknown') RETURNING id"
            ),
            {"t": tid},
        ).scalar_one()

        for chg_id, ext, status in (
            (chg1, "KAN-1", "fresh"),
            (chg1, "KAN-2", "stale"),
            (chg2, "SAMPLE-DOC-1", "unknown"),
        ):
            ev_id = conn.execute(
                text(
                    "INSERT INTO evidence (tenant_id, source_type, source_external_id, "
                    "content_hash, excerpt, observed_at, valid_from, evidence_type, sync_status) "
                    "VALUES (:t, 'jira_issue', :ext, 'h', 'ex', :now, :now, 'direct_observation', "
                    "CAST(:s AS sync_status_enum)) RETURNING id"
                ),
                {"t": tid, "ext": ext, "now": now, "s": status},
            ).scalar_one()
            conn.execute(
                text(
                    "INSERT INTO change_evidence (tenant_id, change_id, evidence_id) "
                    "VALUES (:t, :c, :e)"
                ),
                {"t": tid, "c": chg_id, "e": ev_id},
            )

        scoped = get_sync_status(conn, change_id=chg1)
        assert scoped.evidence.fresh == 1
        assert scoped.evidence.stale == 1
        assert scoped.evidence.unknown == 0

        tenant_wide = get_sync_status(conn)
        assert tenant_wide.evidence.fresh == 1
        assert tenant_wide.evidence.stale == 1
        assert tenant_wide.evidence.unknown == 1
