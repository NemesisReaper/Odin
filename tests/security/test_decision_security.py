"""Security tests for Step 4: authz boundaries, forced RLS, cross-tenant isolation, redaction."""

import json
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text

from services.api.auth import JwksCache, get_db_engine, get_jwks_cache
from services.api.config import Settings, get_settings
from services.api.db import tenant_transaction
from services.api.decisions import record_observation
from services.api.main import app
from tests.conftest import (
    APP_ID,
    JWKS_URL,
    TEST_DATABASE_URL,
    make_fit_token,
    make_jwks_transport,
    unique_tenant_claims,
)
from tests.integration.test_agent_governance import _bootstrap_execution

DECISION_TABLES = (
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


@pytest.fixture
def sec_dec_client(app_engine: Engine) -> TestClient:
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
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.clear()


def test_agent_rejected_on_all_decision_release_endpoints_and_no_impersonation(
    sec_dec_client: TestClient,
) -> None:
    """Group 8: Agent tokens rejected on every decision/release endpoint; decided_by cannot be
    impersonated via request body."""
    c, i = unique_tenant_claims("dec-authz")
    fit = make_fit_token(cloud_id=c, installation_id=i, principal="557058:real-human")
    ex = _bootstrap_execution(sec_dec_client, fit=fit, agent_name="dec-agent")

    agent_hdr = {"Authorization": f"Bearer {ex['token']}", "Idempotency-Key": f"k-{uuid4().hex}"}
    for method, path, payload in [
        (
            "POST",
            f"/v1/changes/{ex['change_id']}/decisions",
            {"verdict": "go", "rationale": "agent try", "conditions": []},
        ),
        (
            "POST",
            f"/v1/decisions/{uuid4()}/supersede",
            {"if_version": 1, "verdict": "go", "rationale": "agent try", "conditions": []},
        ),
        ("GET", f"/v1/changes/{ex['change_id']}/decisions", None),
        ("POST", f"/v1/decisions/{uuid4()}/reassess", None),
        (
            "POST",
            f"/v1/reassessments/{uuid4()}/resolve",
            {"status": "done", "resolution_note": "agent"},
        ),
        ("POST", "/v1/releases", {"change_id": ex["change_id"], "version_label": "v1"}),
        ("GET", f"/v1/releases/{uuid4()}/readiness", None),
        ("POST", f"/v1/releases/{uuid4()}/rollback-analysis", {"sql_text": "SELECT 1;"}),
    ]:
        r = sec_dec_client.request(method, path, headers=agent_hdr, json=payload)
        assert r.status_code == 401, f"expected 401 on {method} {path}, got {r.status_code}"

    # Body field `decided_by` cannot impersonate another human!
    fit_hdr = {"Authorization": f"Bearer {fit}", "Idempotency-Key": f"imp-{uuid4().hex}"}
    created = sec_dec_client.post(
        f"/v1/changes/{ex['change_id']}/decisions",
        headers=fit_hdr,
        json={
            "verdict": "go",
            "rationale": "Real human decision",
            "decided_by": "557058:spoofed-ceo",
            "conditions": [],
        },
    )
    assert created.status_code == 201
    assert created.json()["decided_by"] == "557058:real-human"


def test_cross_tenant_isolation_forced_rls_and_redaction(
    sec_dec_client: TestClient, app_engine: Engine
) -> None:
    """Groups 9 & 12: Cross-tenant isolation, forced RLS on all 10 new tables, secret redaction."""
    ca, ia = unique_tenant_claims("dec-iso-a")
    cb, ib = unique_tenant_claims("dec-iso-b")
    fit_a = make_fit_token(cloud_id=ca, installation_id=ia)
    fit_b = make_fit_token(cloud_id=cb, installation_id=ib)

    ha = {"Authorization": f"Bearer {fit_a}"}
    hb = {"Authorization": f"Bearer {fit_b}"}

    chg_a = sec_dec_client.post(
        "/v1/changes",
        headers={**ha, "Idempotency-Key": f"ca-{uuid4().hex}"},
        json={"source_type": "jira_issue", "source_external_id": "KAN-A"},
    ).json()
    tenant_a = UUID(chg_a["tenant_id"])

    dec_a = sec_dec_client.post(
        f"/v1/changes/{chg_a['id']}/decisions",
        headers={**ha, "Idempotency-Key": f"da-{uuid4().hex}"},
        json={"verdict": "go", "rationale": "Tenant A only", "conditions": []},
    ).json()

    # Tenant B cannot see or reassess Tenant A's decision!
    assert (
        sec_dec_client.get(f"/v1/changes/{chg_a['id']}/decisions", headers=hb).json()["current"]
        is None
    )
    assert (
        sec_dec_client.post(f"/v1/decisions/{dec_a['id']}/reassess", headers=hb).status_code == 404
    )

    # Forced RLS on all 10 new tables.
    with app_engine.connect() as conn:
        rows = (
            conn.execute(
                text(
                    """
                    SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity
                    FROM pg_class c
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'public' AND c.relname = ANY(:tables)
                    """
                ),
                {"tables": list(DECISION_TABLES)},
            )
            .mappings()
            .all()
        )
        by_name = {r["relname"]: r for r in rows}
        for tbl in DECISION_TABLES:
            assert by_name[tbl]["relrowsecurity"] is True
            assert by_name[tbl]["relforcerowsecurity"] is True

    # Group 12: Secrets redacted before persistence in source_observation.
    secret = "odin_exec_superSecretExecutionToken123456"
    with tenant_transaction(app_engine, tenant_a) as conn:
        obs_id = record_observation(
            conn,
            tenant_id=tenant_a,
            source_type="jira_issue",
            source_external_id="KAN-A",
            obs_key="jira_status",
            observed_value={"status": "Done", "authorization": f"Bearer {secret}"},
            source_origin="refresh",
        )
        stored = conn.execute(
            text("SELECT observed_value::text FROM source_observation WHERE id = :id"),
            {"id": obs_id},
        ).scalar_one()
        assert secret not in stored
        assert "[REDACTED]" in json.loads(stored)["authorization"]
