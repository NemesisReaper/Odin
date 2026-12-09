"""Security tests for Step 3: cross-tenant RLS, token boundaries, idempotency, token hygiene."""

from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from sqlalchemy.exc import ProgrammingError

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
from tests.integration.test_agent_governance import _bootstrap_execution

GOV_TABLES = (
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


@pytest.fixture
def sec_gov_client(app_engine: Engine) -> TestClient:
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


def test_cross_tenant_isolation_and_forced_rls_and_grants(
    sec_gov_client: TestClient, app_engine: Engine
) -> None:
    """Group 9: Cross-tenant lease isolation, forced RLS, and immutable contracts."""
    ca, ia = unique_tenant_claims("gov-iso-a")
    cb, ib = unique_tenant_claims("gov-iso-b")
    fit_a = make_fit_token(cloud_id=ca, installation_id=ia)
    fit_b = make_fit_token(cloud_id=cb, installation_id=ib)

    ex_a = _bootstrap_execution(sec_gov_client, fit=fit_a, agent_name="iso-a")
    ex_b = _bootstrap_execution(sec_gov_client, fit=fit_b, agent_name="iso-b")

    # Tenant B acquires services/auth/**
    lease_b = sec_gov_client.post(
        "/v1/agent/leases/acquire",
        headers={
            "Authorization": f"Bearer {ex_b['token']}",
            "Idempotency-Key": f"lb-{uuid4().hex}",
        },
        json={"repo": "odin", "resources": ["services/auth/**"]},
    ).json()

    # Tenant A acquiring the SAME path succeeds (completely isolated!).
    lease_a = sec_gov_client.post(
        "/v1/agent/leases/acquire",
        headers={
            "Authorization": f"Bearer {ex_a['token']}",
            "Idempotency-Key": f"la-{uuid4().hex}",
        },
        json={"repo": "odin", "resources": ["services/auth/**"]},
    )
    assert lease_a.status_code == 201

    # Tenant A cannot renew or release Tenant B's lease.
    assert (
        sec_gov_client.post(
            f"/v1/agent/leases/{lease_b['lease_id']}/renew",
            headers={"Authorization": f"Bearer {ex_a['token']}"},
            json={"fencing_token": lease_b["fencing_token"]},
        ).status_code
        == 404
    )

    # Verify RLS enabled & forced on all 9 new tables, and immutable grants.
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
                {"tables": list(GOV_TABLES)},
            )
            .mappings()
            .all()
        )
        by_name = {r["relname"]: r for r in rows}
        for tbl in GOV_TABLES:
            assert by_name[tbl]["relrowsecurity"] is True
            assert by_name[tbl]["relforcerowsecurity"] is True

    tenant_a = UUID(ex_a["tenant_id"])
    with pytest.raises(ProgrammingError):
        with tenant_transaction(app_engine, tenant_a) as conn:
            conn.execute(
                text("UPDATE task_contract SET repo = 'hacked' WHERE id = :id"),
                {"id": UUID(ex_a["contract_id"])},
            )
    with pytest.raises(ProgrammingError):
        with tenant_transaction(app_engine, tenant_a) as conn:
            conn.execute(text("DELETE FROM lease"))
    with pytest.raises(ProgrammingError):
        with tenant_transaction(app_engine, tenant_a) as conn:
            conn.execute(text("DELETE FROM agent_credential"))
    with pytest.raises(ProgrammingError):
        with tenant_transaction(app_engine, tenant_a) as conn:
            conn.execute(text("DELETE FROM policy_decision"))


def test_token_boundary_agent_rejected_on_human_and_fit_rejected_on_agent(
    sec_gov_client: TestClient,
) -> None:
    """Group 10: Agent token rejected on every human endpoint; FIT rejected on agent endpoints."""
    c, i = unique_tenant_claims("boundary")
    fit = make_fit_token(cloud_id=c, installation_id=i)
    ex = _bootstrap_execution(sec_gov_client, fit=fit, agent_name="bound-agent")

    agent_hdr = {"Authorization": f"Bearer {ex['token']}", "Idempotency-Key": f"k-{uuid4().hex}"}
    fit_hdr = {"Authorization": f"Bearer {fit}", "Idempotency-Key": f"k-{uuid4().hex}"}

    # Agent token rejected on ALL human endpoints!
    human_calls = [
        ("POST", "/v1/agents", {"name": "rogue", "owner": "agent"}),
        ("POST", "/v1/task-contracts", {"change_id": ex["change_id"], "repo": "odin"}),
        (
            "POST",
            f"/v1/agents/{ex['agent_id']}/executions",
            {"change_id": ex["change_id"], "contract_id": ex["contract_id"]},
        ),
        ("POST", f"/v1/executions/{ex['execution_id']}/revoke", {"reason": "self"}),
        ("POST", f"/v1/leases/{uuid4()}/override-release", {"reason": "self"}),
        ("GET", f"/v1/changes/{ex['change_id']}/coordination", None),
        ("POST", f"/v1/approvals/{uuid4()}/decide", {"decision": "approved", "reason": "self"}),
    ]
    for method, path, payload in human_calls:
        resp = sec_gov_client.request(method, path, headers=agent_hdr, json=payload)
        assert resp.status_code == 401, f"expected 401 on {method} {path}, got {resp.status_code}"
        assert resp.json()["error"]["code"] == "unauthenticated"

    # FIT token rejected on agent endpoints!
    for method, path, payload in [
        ("POST", "/v1/agent/leases/acquire", {"repo": "odin", "resources": ["services/a.py"]}),
        ("POST", "/v1/agent/heartbeat", None),
    ]:
        resp = sec_gov_client.request(method, path, headers=fit_hdr, json=payload)
        assert resp.status_code == 401
        assert resp.json()["error"]["code"] == "unauthenticated"


def test_idempotent_acquire_and_raw_token_never_stored_in_db(
    sec_gov_client: TestClient, app_engine: Engine
) -> None:
    """Group 11: Idempotent acquire returns same lease; raw execution token never stored in DB."""
    c, i = unique_tenant_claims("idem-tok")
    fit = make_fit_token(cloud_id=c, installation_id=i)
    ex = _bootstrap_execution(sec_gov_client, fit=fit, agent_name="idem-agent")
    raw_token = ex["token"]
    tenant_id = UUID(ex["tenant_id"])

    idem_key = f"acq-idem-{uuid4().hex}"
    hdr = {"Authorization": f"Bearer {raw_token}", "Idempotency-Key": idem_key}
    r1 = sec_gov_client.post(
        "/v1/agent/leases/acquire",
        headers=hdr,
        json={"repo": "odin", "resources": ["services/auth/x.py"]},
    )
    r2 = sec_gov_client.post(
        "/v1/agent/leases/acquire",
        headers=hdr,
        json={"repo": "odin", "resources": ["services/auth/x.py"]},
    )
    assert r1.status_code == 201 and r2.status_code == 201
    assert r1.json() == r2.json()

    # Raw execution token must NEVER appear anywhere in Postgres!
    with tenant_transaction(app_engine, tenant_id) as conn:
        for query in (
            "SELECT token_hash FROM agent_credential",
            "SELECT payload::text FROM audit_event",
            "SELECT COALESCE(reason, '') FROM policy_decision",
            "SELECT response_body::text FROM idempotency_key",
        ):
            for val in conn.execute(text(query)).scalars().all():
                assert raw_token not in val
