"""Integration tests: Change, Evidence, Idempotency, Audit timeline, and /v1/audit/verify."""

from collections.abc import Iterator
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text

from services.api.auth import JwksCache, get_db_engine, get_jwks_cache
from services.api.config import Settings, get_settings
from services.api.db import tenant_transaction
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
def api_client(app_engine: Engine) -> Iterator[TestClient]:
    settings = Settings(
        database_url=TEST_DATABASE_URL,
        forge_app_id=APP_ID,
        forge_jwks_url=JWKS_URL,
        jwt_leeway_seconds=0,
        evidence_max_excerpt_chars=500,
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


def test_idempotent_replay_and_conflict(api_client: TestClient, app_engine: Engine) -> None:
    """Group 6: Same key+body replays exact response (1 Change); different body => conflict."""
    cloud_id, inst_id = unique_tenant_claims("idem")
    token = make_fit_token(cloud_id=cloud_id, installation_id=inst_id)
    idem_key = f"idem-{uuid4().hex}"
    headers = {"Authorization": f"Bearer {token}", "Idempotency-Key": idem_key}

    first = api_client.post(
        "/v1/changes",
        headers=headers,
        json={"source_type": "jira_issue", "source_external_id": "KAN-101"},
    )
    assert first.status_code == 201, first.text
    first_body = first.json()
    assert first_body["source_verified"] is False
    assert first_body["source_external_id"] == "KAN-101"

    # Exact replay -> same status, same Change ID, still only 1 Change in DB.
    replay = api_client.post(
        "/v1/changes",
        headers=headers,
        json={"source_type": "jira_issue", "source_external_id": "KAN-101"},
    )
    assert replay.status_code == 201
    assert replay.json() == first_body

    tenant_id = first_body["tenant_id"]
    with tenant_transaction(app_engine, tenant_id) as conn:
        count = conn.execute(text("SELECT COUNT(*) FROM change")).scalar_one()
        assert count == 1

    # Same key with a DIFFERENT body -> 409 idempotency_conflict.
    conflict = api_client.post(
        "/v1/changes",
        headers=headers,
        json={"source_type": "jira_issue", "source_external_id": "KAN-999"},
    )
    assert conflict.status_code == 409
    assert conflict.json()["error"]["code"] == "idempotency_conflict"

    # Missing Idempotency-Key -> 422 validation_error.
    missing = api_client.post(
        "/v1/changes",
        headers={"Authorization": f"Bearer {token}"},
        json={"source_type": "jira_issue", "source_external_id": "KAN-102"},
    )
    assert missing.status_code == 422
    assert missing.json()["error"]["code"] == "validation_error"


def test_changes_evidence_audit_and_verify_end_to_end(api_client: TestClient) -> None:
    """Full foundation API flow: create change, get/list, attach evidence, reject huge excerpt,
    paginated audit timeline, and /v1/audit/verify OK."""
    cloud_id, inst_id = unique_tenant_claims("e2e-api")
    token = make_fit_token(cloud_id=cloud_id, installation_id=inst_id)
    auth_headers = {"Authorization": f"Bearer {token}"}

    # Create Change
    create_resp = api_client.post(
        "/v1/changes",
        headers={**auth_headers, "Idempotency-Key": f"chg-{uuid4().hex}"},
        json={"source_type": "jira_issue", "source_external_id": "KAN-42"},
    )
    assert create_resp.status_code == 201
    change_id = create_resp.json()["id"]

    # GET /v1/changes/{id}
    get_resp = api_client.get(f"/v1/changes/{change_id}", headers=auth_headers)
    assert get_resp.status_code == 200
    assert get_resp.json()["id"] == change_id

    # GET /v1/changes?source_external_id=KAN-42
    list_resp = api_client.get("/v1/changes?source_external_id=KAN-42", headers=auth_headers)
    assert list_resp.status_code == 200
    assert len(list_resp.json()["items"]) == 1
    assert list_resp.json()["items"][0]["id"] == change_id

    # Attach valid Evidence
    now_iso = datetime.now(UTC).isoformat()
    ev_resp = api_client.post(
        f"/v1/changes/{change_id}/evidence",
        headers={**auth_headers, "Idempotency-Key": f"ev-{uuid4().hex}"},
        json={
            "source_type": "jira_issue",
            "source_external_id": "KAN-42",
            "source_url": "https://odin-labs.atlassian.net/browse/KAN-42",
            "content_hash": "sha256:deadbeef",
            "excerpt": "Short verified excerpt from KAN-42.",
            "observed_at": now_iso,
            "valid_from": now_iso,
            "evidence_type": "direct_observation",
            "confidence": 0.95,
            "provenance": {"collector": "test"},
        },
    )
    assert ev_resp.status_code == 201, ev_resp.text
    ev_id = ev_resp.json()["id"]

    # Reject full-document payload exceeding evidence_max_excerpt_chars (500 in test settings).
    huge_resp = api_client.post(
        f"/v1/changes/{change_id}/evidence",
        headers={**auth_headers, "Idempotency-Key": f"ev-huge-{uuid4().hex}"},
        json={
            "source_type": "jira_issue",
            "source_external_id": "KAN-42",
            "content_hash": "sha256:huge",
            "excerpt": "X" * 501,
            "observed_at": now_iso,
            "valid_from": now_iso,
            "evidence_type": "direct_observation",
        },
    )
    assert huge_resp.status_code == 422
    assert huge_resp.json()["error"]["code"] == "validation_error"

    # GET /v1/changes/{id}/audit (paginated; includes created, attached, and denied attempt).
    audit_resp = api_client.get(
        f"/v1/changes/{change_id}/audit?limit=5&offset=0", headers=auth_headers
    )
    assert audit_resp.status_code == 200
    page = audit_resp.json()
    assert page["total"] == 3
    actions = [item["action"] for item in page["items"]]
    assert "change.created" in actions
    assert "evidence.attached" in actions
    assert any(ev_id in item["evidence_ids"] for item in page["items"])
    assert any(item["outcome"] == "denied" for item in page["items"])
    assert all(item["trace_id"] and item["request_id"] for item in page["items"])

    # GET /v1/audit/verify -> OK
    verify_resp = api_client.get("/v1/audit/verify", headers=auth_headers)
    assert verify_resp.status_code == 200
    v = verify_resp.json()
    assert v["ok"] is True
    assert v["checked_events"] >= 3
    assert v["broken_seq"] is None
