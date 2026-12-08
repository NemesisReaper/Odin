"""Security tests: redaction in DB audit_event + spoofed tenant_id ignored and audited."""

from collections.abc import Iterator
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from odin_evidence.audit import AuditWriter
from sqlalchemy import Engine, text

from services.api.auth import JwksCache, get_db_engine, get_jwks_cache
from services.api.config import Settings, get_settings
from services.api.db import provision_tenant, tenant_transaction
from services.api.main import app
from tests.conftest import (
    APP_ID,
    JWKS_URL,
    TEST_DATABASE_URL,
    make_fit_token,
    make_jwks_transport,
    unique_tenant_claims,
)


@pytest.fixture
def sec_client(app_engine: Engine) -> Iterator[TestClient]:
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
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.clear()


def test_redaction_prevents_secrets_in_audit_event_db(app_engine: Engine) -> None:
    """Group 7: Tokens, JWTs, x-forge-oauth-*, and API keys never reach audit_event.payload."""
    cloud_id, inst_id = unique_tenant_claims("redact-db")
    tenant_id = provision_tenant(
        app_engine,
        cloud_id=cloud_id,
        installation_id=inst_id,
        site_url=None,
        environment="DEVELOPMENT",
    )
    writer = AuditWriter()
    fake_jwt = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJ1c2VyMTIzIn0.sigValue9876543210"
    secrets = {
        "authorization": f"Bearer {fake_jwt}",
        "x-forge-oauth-system": "forge-system-oauth-secret-123",
        "x-forge-oauth-user": "forge-user-oauth-secret-456",
        "api_key": "sk-live-secretapikey1234567890",
        "raw_note": f"Bearer inlineTok777 {fake_jwt} ghp_1234567890abcdefghij1234567890",
    }

    with tenant_transaction(app_engine, tenant_id) as conn:
        ev = writer.record(
            conn,
            tenant_id=tenant_id,
            actor_type="user",
            actor_id="557058:redact",
            action="secret.test",
            target_type="change",
            target_id="chg-1",
            outcome="success",
            payload=secrets,
        )

    with tenant_transaction(app_engine, tenant_id) as conn:
        stored_payload = conn.execute(
            text("SELECT payload::text FROM audit_event WHERE id = :id"),
            {"id": ev.id},
        ).scalar_one()

    for leaked in (
        fake_jwt,
        "forge-system-oauth-secret-123",
        "forge-user-oauth-secret-456",
        "sk-live-secretapikey1234567890",
        "inlineTok777",
        "ghp_1234567890abcdefghij1234567890",
    ):
        assert leaked not in stored_payload


def test_spoofed_tenant_id_ignored_and_audited(sec_client: TestClient, app_engine: Engine) -> None:
    """Group 8: Spoofed tenant_id in body, query, and headers is ignored and audited."""
    c_a, i_a = unique_tenant_claims("spoof-a")
    c_b, i_b = unique_tenant_claims("spoof-b")
    tenant_b = provision_tenant(
        app_engine, cloud_id=c_b, installation_id=i_b, site_url=None, environment="DEVELOPMENT"
    )
    token_a = make_fit_token(cloud_id=c_a, installation_id=i_a)

    resp = sec_client.post(
        f"/v1/changes?tenant_id={tenant_b}",
        headers={
            "Authorization": f"Bearer {token_a}",
            "Idempotency-Key": f"spoof-{uuid4().hex}",
            "X-Tenant-Id": str(tenant_b),
        },
        json={
            "tenant_id": str(tenant_b),
            "source_type": "jira_issue",
            "source_external_id": "KAN-SPOOF",
        },
    )
    assert resp.status_code == 201, resp.text
    created = resp.json()
    tenant_a = UUID(created["tenant_id"])
    assert tenant_a != tenant_b

    # Tenant B must have zero changes.
    with tenant_transaction(app_engine, tenant_b) as conn:
        assert conn.execute(text("SELECT COUNT(*) FROM change")).scalar_one() == 0

    # Tenant A's audit log must contain the denied spoofing attempt covering query, header, body.
    with tenant_transaction(app_engine, tenant_a) as conn:
        spoof_event = (
            conn.execute(
                text(
                    "SELECT action, outcome, payload FROM audit_event "
                    "WHERE action = 'auth.spoofed_tenant_id_ignored'"
                )
            )
            .mappings()
            .first()
        )
        assert spoof_event is not None
        assert spoof_event["outcome"] == "denied"
        assert set(spoof_event["payload"]["sources"]) == {"query", "header", "body"}
