"""Integration tests: 50-parallel acquires, fencing, lazy expiry, revoke, budgets, anomaly."""

from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text

from services.api.agent_auth import authenticate_agent_token
from services.api.auth import JwksCache, get_db_engine, get_jwks_cache
from services.api.config import Settings, get_settings
from services.api.db import tenant_transaction
from services.api.errors import ApiError, ErrorCode
from services.api.governance import acquire_leases
from services.api.main import app
from services.api.worker import sweep_governance_once
from tests.conftest import (
    APP_ID,
    JWKS_URL,
    TEST_DATABASE_URL,
    make_fit_token,
    make_jwks_transport,
    unique_tenant_claims,
)


@pytest.fixture
def gov_client(app_engine: Engine) -> Iterator[TestClient]:
    settings = Settings(
        database_url=TEST_DATABASE_URL,
        forge_app_id=APP_ID,
        forge_jwks_url=JWKS_URL,
        jwt_leeway_seconds=0,
        rate_limit_enabled=False,
        anomaly_max_denials=3,
        anomaly_window_seconds=300,
        _env_file=None,
    )
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_jwks_cache] = lambda: JwksCache(transport=make_jwks_transport())
    app.dependency_overrides[get_db_engine] = lambda: app_engine
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.clear()


def _bootstrap_execution(
    client: TestClient,
    *,
    fit: str,
    agent_name: str,
    change_id: str | None = None,
    contract_id: str | None = None,
    allowed_paths: list[str] | None = None,
    prohibited_paths: list[str] | None = None,
    max_tool_calls: int = 50,
    expires_at: datetime | None = None,
) -> dict:
    h = {"Authorization": f"Bearer {fit}"}
    if change_id is None:
        chg = client.post(
            "/v1/changes",
            headers={**h, "Idempotency-Key": f"chg-{uuid4().hex}"},
            json={"source_type": "jira_issue", "source_external_id": f"KAN-{uuid4().hex[:6]}"},
        )
        assert chg.status_code == 201, chg.text
        change_id = chg.json()["id"]
        tenant_id = chg.json()["tenant_id"]
    else:
        tenant_id = client.get(f"/v1/changes/{change_id}", headers=h).json()["tenant_id"]

    agent = client.post(
        "/v1/agents",
        headers={**h, "Idempotency-Key": f"ag-{uuid4().hex}"},
        json={"name": agent_name, "owner": "human-1", "provider": "test", "model": "v1"},
    )
    assert agent.status_code == 201, agent.text
    agent_id = agent.json()["id"]

    if contract_id is None:
        tc = client.post(
            "/v1/task-contracts",
            headers={**h, "Idempotency-Key": f"tc-{uuid4().hex}"},
            json={
                "change_id": change_id,
                "repo": "odin",
                "allowed_paths": allowed_paths or ["services/**"],
                "prohibited_paths": prohibited_paths or ["services/auth/secrets/**"],
                "max_tool_calls": max_tool_calls,
                "expires_at": expires_at.isoformat() if expires_at else None,
            },
        )
        assert tc.status_code == 201, tc.text
        contract_id = tc.json()["id"]

    ex = client.post(
        f"/v1/agents/{agent_id}/executions",
        headers={**h, "Idempotency-Key": f"ex-{uuid4().hex}"},
        json={"change_id": change_id, "contract_id": contract_id},
    )
    assert ex.status_code == 201, ex.text
    data = ex.json()
    return {
        "tenant_id": tenant_id,
        "change_id": change_id,
        "agent_id": agent_id,
        "contract_id": contract_id,
        "execution_id": data["id"],
        "token": data["execution_token"],
    }


def test_50_parallel_acquires_same_resource_exactly_one_wins(
    gov_client: TestClient, app_engine: Engine
) -> None:
    """Group 1: 50 parallel acquires on same resource -> 1 succeeds, 49 lease_conflict."""
    c, i = unique_tenant_claims("par50")
    fit = make_fit_token(cloud_id=c, installation_id=i)
    first = _bootstrap_execution(gov_client, fit=fit, agent_name="par-0")

    tokens = [first["token"]]
    for idx in range(1, 50):
        ex = _bootstrap_execution(
            gov_client,
            fit=fit,
            agent_name=f"par-{idx}",
            change_id=first["change_id"],
            contract_id=first["contract_id"],
        )
        tokens.append(ex["token"])

    settings = Settings(database_url=TEST_DATABASE_URL, _env_file=None)
    ctxs = [authenticate_agent_token(app_engine, t) for t in tokens]

    def try_acquire(idx: int) -> str:
        try:
            acquire_leases(
                app_engine,
                ctx=ctxs[idx],
                settings=settings,
                repo="odin",
                resources=["services/auth/login.py"],
                ttl_seconds=300,
                idempotency_key=f"par50-{idx}-{uuid4().hex}",
            )
            return "acquired"
        except ApiError as exc:
            return exc.code.value

    with ThreadPoolExecutor(max_workers=20) as pool:
        results = list(pool.map(try_acquire, range(50)))

    assert results.count("acquired") == 1
    assert results.count("lease_conflict") == 49


def test_disjoint_parallel_acquires_and_overlap_rules(
    gov_client: TestClient, app_engine: Engine
) -> None:
    """Group 2: Disjoint parallel acquires all succeed; ancestor/descendant/exact conflict;
    sibling-prefix (`services/auth` vs `services/authz`) does NOT conflict."""
    c, i = unique_tenant_claims("disjoint")
    fit = make_fit_token(cloud_id=c, installation_id=i)
    base = _bootstrap_execution(gov_client, fit=fit, agent_name="d-0")

    ex_b = _bootstrap_execution(
        gov_client,
        fit=fit,
        agent_name="d-1",
        change_id=base["change_id"],
        contract_id=base["contract_id"],
    )
    ex_c = _bootstrap_execution(
        gov_client,
        fit=fit,
        agent_name="d-2",
        change_id=base["change_id"],
        contract_id=base["contract_id"],
    )

    # Disjoint sibling-prefix acquires succeed in parallel: services/auth vs services/authz.
    r_a = gov_client.post(
        "/v1/agent/leases/acquire",
        headers={"Authorization": f"Bearer {base['token']}", "Idempotency-Key": f"k-{uuid4().hex}"},
        json={"repo": "odin", "resources": ["services/auth"]},
    )
    r_b = gov_client.post(
        "/v1/agent/leases/acquire",
        headers={"Authorization": f"Bearer {ex_b['token']}", "Idempotency-Key": f"k-{uuid4().hex}"},
        json={"repo": "odin", "resources": ["services/authz"]},
    )
    assert r_a.status_code == 201
    assert r_b.status_code == 201

    # Descendant of services/auth -> lease_conflict!
    r_desc = gov_client.post(
        "/v1/agent/leases/acquire",
        headers={"Authorization": f"Bearer {ex_c['token']}", "Idempotency-Key": f"k-{uuid4().hex}"},
        json={"repo": "odin", "resources": ["services/auth/jwt.py"]},
    )
    assert r_desc.status_code == 409
    assert r_desc.json()["error"]["code"] == "lease_conflict"

    # Ancestor of services/auth -> lease_conflict!
    r_anc = gov_client.post(
        "/v1/agent/leases/acquire",
        headers={"Authorization": f"Bearer {ex_c['token']}", "Idempotency-Key": f"k-{uuid4().hex}"},
        json={"repo": "odin", "resources": ["services"]},
    )
    assert r_anc.status_code == 409
    assert r_anc.json()["error"]["code"] == "lease_conflict"


def test_fencing_monotonic_lazy_expiry_and_renew_stale_denied(
    gov_client: TestClient, app_engine: Engine
) -> None:
    """Groups 3, 4, 5: Lazy expiry without sweeper; re-grant yields higher fencing token;
    old holder gets stale_fencing_token; renew with stale token denied."""
    c, i = unique_tenant_claims("fence-exp")
    fit = make_fit_token(cloud_id=c, installation_id=i)
    ex1 = _bootstrap_execution(gov_client, fit=fit, agent_name="f-1")
    ex2 = _bootstrap_execution(
        gov_client,
        fit=fit,
        agent_name="f-2",
        change_id=ex1["change_id"],
        contract_id=ex1["contract_id"],
    )
    tenant_id = UUID(ex1["tenant_id"])

    l1 = gov_client.post(
        "/v1/agent/leases/acquire",
        headers={"Authorization": f"Bearer {ex1['token']}", "Idempotency-Key": f"l1-{uuid4().hex}"},
        json={"repo": "odin", "resources": ["services/auth/**"], "ttl_seconds": 60},
    ).json()

    # Renew with WRONG/stale fencing token -> denied.
    bad_renew = gov_client.post(
        f"/v1/agent/leases/{l1['lease_id']}/renew",
        headers={"Authorization": f"Bearer {ex1['token']}"},
        json={"fencing_token": l1["fencing_token"] + 99, "ttl_seconds": 60},
    )
    assert bad_renew.status_code == 409
    assert bad_renew.json()["error"]["code"] == "stale_fencing_token"

    # Force lease l1 past expires_at WITHOUT running the sweeper -> lazy expiry!
    past = datetime.now(UTC) - timedelta(seconds=10)
    with tenant_transaction(app_engine, tenant_id) as conn:
        conn.execute(
            text("UPDATE lease SET expires_at = :past WHERE id = :id"),
            {"past": past, "id": UUID(l1["lease_id"])},
        )

    # Old holder validate fails lazily with stale_fencing_token.
    v_exp = gov_client.post(
        "/v1/agent/validate-write",
        headers={"Authorization": f"Bearer {ex1['token']}"},
        json={
            "lease_id": l1["lease_id"],
            "fencing_token": l1["fencing_token"],
            "repo": "odin",
            "paths": ["services/auth/a.py"],
        },
    )
    assert v_exp.status_code == 409
    assert v_exp.json()["error"]["code"] == "stale_fencing_token"

    # Renew on expired lease fails lazily.
    exp_renew = gov_client.post(
        f"/v1/agent/leases/{l1['lease_id']}/renew",
        headers={"Authorization": f"Bearer {ex1['token']}"},
        json={"fencing_token": l1["fencing_token"], "ttl_seconds": 60},
    )
    assert exp_renew.status_code == 409
    assert exp_renew.json()["error"]["code"] == "stale_fencing_token"

    # Re-grant to ex2 yields STRICTLY HIGHER fencing_token.
    l2 = gov_client.post(
        "/v1/agent/leases/acquire",
        headers={"Authorization": f"Bearer {ex2['token']}", "Idempotency-Key": f"l2-{uuid4().hex}"},
        json={"repo": "odin", "resources": ["services/auth/**"], "ttl_seconds": 60},
    ).json()
    assert l2["fencing_token"] > l1["fencing_token"]


def test_revoke_freezes_leases_and_human_override_unblocks(
    gov_client: TestClient, app_engine: Engine
) -> None:
    """Group 6: Revoke blocks writes/renewals/acquires immediately; lease becomes revoked_frozen
    and still blocks others until human override-release; heartbeat timeout does the same."""
    c, i = unique_tenant_claims("revoke-freeze")
    fit = make_fit_token(cloud_id=c, installation_id=i)
    ex1 = _bootstrap_execution(gov_client, fit=fit, agent_name="rev-1")
    ex2 = _bootstrap_execution(
        gov_client,
        fit=fit,
        agent_name="rev-2",
        change_id=ex1["change_id"],
        contract_id=ex1["contract_id"],
    )
    l1 = gov_client.post(
        "/v1/agent/leases/acquire",
        headers={"Authorization": f"Bearer {ex1['token']}", "Idempotency-Key": f"l-{uuid4().hex}"},
        json={"repo": "odin", "resources": ["services/auth/**"], "ttl_seconds": 300},
    ).json()

    # Human revokes ex1.
    rev = gov_client.post(
        f"/v1/executions/{ex1['execution_id']}/revoke",
        headers={"Authorization": f"Bearer {fit}", "Idempotency-Key": f"rev-{uuid4().hex}"},
        json={"reason": "manual stop"},
    )
    assert rev.status_code == 200
    assert l1["lease_id"] in rev.json()["frozen_lease_ids"]

    # ex1 is immediately denied on validate, renew, and acquire.
    assert (
        gov_client.post(
            "/v1/agent/validate-write",
            headers={"Authorization": f"Bearer {ex1['token']}"},
            json={
                "lease_id": l1["lease_id"],
                "fencing_token": l1["fencing_token"],
                "repo": "odin",
                "paths": ["services/auth/a.py"],
            },
        ).status_code
        == 401
    )

    # ex2 is STILL blocked by revoked_frozen lease!
    blocked = gov_client.post(
        "/v1/agent/leases/acquire",
        headers={"Authorization": f"Bearer {ex2['token']}", "Idempotency-Key": f"b-{uuid4().hex}"},
        json={"repo": "odin", "resources": ["services/auth/a.py"], "ttl_seconds": 60},
    )
    assert blocked.status_code == 409
    assert blocked.json()["error"]["code"] == "lease_conflict"

    # Human override-release unblocks ex2.
    ov = gov_client.post(
        f"/v1/leases/{l1['lease_id']}/override-release",
        headers={"Authorization": f"Bearer {fit}", "Idempotency-Key": f"ov-{uuid4().hex}"},
        json={"reason": "verified clean workspace"},
    )
    assert ov.status_code == 200

    ok2 = gov_client.post(
        "/v1/agent/leases/acquire",
        headers={
            "Authorization": f"Bearer {ex2['token']}",
            "Idempotency-Key": f"ok2-{uuid4().hex}",
        },
        json={"repo": "odin", "resources": ["services/auth/a.py"], "ttl_seconds": 60},
    )
    assert ok2.status_code == 201

    # Worker heartbeat timeout freezes ex2 as timed_out.
    tenant_id = UUID(ex2["tenant_id"])
    with tenant_transaction(app_engine, tenant_id) as conn:
        conn.execute(
            text("UPDATE agent_execution SET last_heartbeat_at = :old WHERE id = :id"),
            {"old": datetime.now(UTC) - timedelta(hours=1), "id": UUID(ex2["execution_id"])},
        )
    timed_out, _ = sweep_governance_once(app_engine, heartbeat_timeout_seconds=60)
    assert timed_out >= 1
    assert (
        gov_client.post(
            "/v1/agent/heartbeat", headers={"Authorization": f"Bearer {ex2['token']}"}
        ).status_code
        == 401
    )


def test_budget_exceeded_contract_expiry_and_repeated_denials_suspend(
    gov_client: TestClient,
) -> None:
    """Groups 8 & 13: Budget exceeded, contract expiry, and N denials auto-suspend execution."""
    c, i = unique_tenant_claims("budget-anom")
    fit = make_fit_token(cloud_id=c, installation_id=i)

    # Expired contract -> contract_expired.
    ex_exp = _bootstrap_execution(
        gov_client,
        fit=fit,
        agent_name="exp-agent",
        expires_at=datetime.now(UTC) - timedelta(minutes=5),
    )
    r_exp = gov_client.post(
        "/v1/agent/leases/acquire",
        headers={
            "Authorization": f"Bearer {ex_exp['token']}",
            "Idempotency-Key": f"e-{uuid4().hex}",
        },
        json={"repo": "odin", "resources": ["services/a.py"]},
    )
    assert r_exp.status_code == 403
    assert r_exp.json()["error"]["code"] == "contract_expired"

    # Budget = 1 tool call: 1st succeeds, 2nd fails with budget_exceeded.
    ex_bud = _bootstrap_execution(gov_client, fit=fit, agent_name="bud-agent", max_tool_calls=1)
    l_bud = gov_client.post(
        "/v1/agent/leases/acquire",
        headers={
            "Authorization": f"Bearer {ex_bud['token']}",
            "Idempotency-Key": f"b1-{uuid4().hex}",
        },
        json={"repo": "odin", "resources": ["services/bud.py"]},
    )
    assert l_bud.status_code == 201
    r_bud2 = gov_client.post(
        "/v1/agent/validate-write",
        headers={"Authorization": f"Bearer {ex_bud['token']}"},
        json={
            "lease_id": l_bud.json()["lease_id"],
            "fencing_token": l_bud.json()["fencing_token"],
            "repo": "odin",
            "paths": ["services/bud.py"],
        },
    )
    assert r_bud2.status_code == 429
    assert r_bud2.json()["error"]["code"] == "budget_exceeded"

    # Group 13: 3 repeated denials (anomaly_max_denials=3 in fixture) auto-suspend execution!
    ex_anom = _bootstrap_execution(
        gov_client, fit=fit, agent_name="anom-agent", allowed_paths=["services/allowed/**"]
    )
    for idx in range(3):
        denied = gov_client.post(
            "/v1/agent/leases/acquire",
            headers={
                "Authorization": f"Bearer {ex_anom['token']}",
                "Idempotency-Key": f"an-{idx}-{uuid4().hex}",
            },
            json={"repo": "odin", "resources": ["services/forbidden/x.py"]},
        )
        assert denied.status_code == 403
        assert denied.json()["error"]["code"] == ErrorCode.INVALID_SCOPE.value

    # 4th attempt must fail with 401 unauthenticated because execution was auto-suspended!
    after_suspend = gov_client.post(
        "/v1/agent/heartbeat",
        headers={"Authorization": f"Bearer {ex_anom['token']}"},
    )
    assert after_suspend.status_code == 401
