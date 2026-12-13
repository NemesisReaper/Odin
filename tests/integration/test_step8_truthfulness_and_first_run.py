"""Integration tests for Step 8: truthfulness labels, confirm-impl, duplicate collapse,
full [SAMPLE] first-run scenario, and GET /v1/changes/{id}/overview budget.
"""

import json
import time
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
from odin_evidence.audit import verify_chain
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
from tests.integration.test_requirements_traceability import KAN1_V1, _seed_jira_evidence


def _make_client(app_engine: Engine) -> TestClient:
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
    return TestClient(app)


def test_confirm_impl_link_and_collapse_duplicate_ambiguous_findings(
    app_engine: Engine,
) -> None:
    client = _make_client(app_engine)
    c, i = unique_tenant_claims("s8-truth")
    fit = make_fit_token(cloud_id=c, installation_id=i)
    h = {"Authorization": f"Bearer {fit}"}

    who = client.get("/v1/whoami", headers=h).json()
    tenant_id = UUID(who["tenant"]["id"])
    ch_id = UUID(
        client.post(
            "/v1/changes",
            headers={**h, "Idempotency-Key": f"ch-{uuid4()}"},
            json={"source_type": "jira_issue", "source_external_id": "KAN-1"},
        ).json()["id"]
    )
    _seed_jira_evidence(
        app_engine,
        tenant_id=tenant_id,
        change_id=ch_id,
        issue_key="KAN-1",
        excerpt=KAN1_V1,
        source_version="v1",
    )

    # Refresh requirements: AC3 is ambiguous and MUST NOT also produce requirement_untested.
    r = client.post(
        f"/v1/changes/{ch_id}/requirements/refresh",
        headers={**h, "Idempotency-Key": f"rf-{uuid4()}"},
    )
    assert r.status_code == 200

    with tenant_transaction(app_engine, tenant_id) as conn:
        ac3_findings = (
            conn.execute(
                text(
                    "SELECT rule_id FROM finding WHERE change_id = :cid AND status = 'open' "
                    "AND details->>'req_id' = 'KAN-1#AC3'"
                ),
                {"cid": ch_id},
            )
            .scalars()
            .all()
        )
    assert ac3_findings == ["requirement_ambiguous"]

    # Confirm implementation link for KAN-1#AC1 (human-only, audited, idempotent).
    idem = f"ci-{uuid4()}"
    conf = client.post(
        f"/v1/changes/{ch_id}/traceability/confirm-impl",
        headers={**h, "Idempotency-Key": idem},
        json={
            "req_id": "KAN-1#AC1",
            "target_key": "services/auth/claims.py::build_claims",
            "evidence_file": "services/auth/claims.py",
            "line_start": 3,
        },
    )
    assert conf.status_code == 200
    assert conf.json()["link"]["status"] == "confirmed"
    # Idempotent replay returns identical response.
    conf_replay = client.post(
        f"/v1/changes/{ch_id}/traceability/confirm-impl",
        headers={**h, "Idempotency-Key": idem},
        json={
            "req_id": "KAN-1#AC1",
            "target_key": "services/auth/claims.py::build_claims",
            "evidence_file": "services/auth/claims.py",
            "line_start": 3,
        },
    )
    assert conf_replay.status_code == 200
    assert conf_replay.json()["link"]["id"] == conf.json()["link"]["id"]


def test_full_sample_scenario_overview_budget_and_safe_removal(
    app_engine: Engine,
) -> None:
    client = _make_client(app_engine)
    c1, i1 = unique_tenant_claims("s8-sample-a")
    fit_a = make_fit_token(cloud_id=c1, installation_id=i1)
    ha = {"Authorization": f"Bearer {fit_a}"}

    c2, i2 = unique_tenant_claims("s8-sample-b")
    fit_b = make_fit_token(cloud_id=c2, installation_id=i2)
    hb = {"Authorization": f"Bearer {fit_b}"}

    tenant_a = UUID(client.get("/v1/whoami", headers=ha).json()["tenant"]["id"])
    # Create a real Change + real Evidence on Tenant A (must NEVER be altered by sample cleanup).
    ch_a = UUID(
        client.post(
            "/v1/changes",
            headers={**ha, "Idempotency-Key": f"cha-{uuid4()}"},
            json={"source_type": "jira_issue", "source_external_id": "STRANGER-1"},
        ).json()["id"]
    )
    real_ev_id = _seed_jira_evidence(
        app_engine,
        tenant_id=tenant_a,
        change_id=ch_a,
        issue_key="STRANGER-1",
        excerpt="Real untouched Jira issue text.",
        source_version="real-v1",
    )

    # Also create a Change on Tenant B to verify cross-tenant isolation during sample removal.
    ch_b = UUID(
        client.post(
            "/v1/changes",
            headers={**hb, "Idempotency-Key": f"chb-{uuid4()}"},
            json={"source_type": "jira_issue", "source_external_id": "OTHER-1"},
        ).json()["id"]
    )
    client.post(
        f"/v1/admin/sample-data?change_id={ch_b}",
        headers={**hb, "Idempotency-Key": f"sb-{uuid4()}"},
    )

    # Load full [SAMPLE] scenario on Tenant A's Change.
    load1 = client.post(
        f"/v1/admin/sample-data?change_id={ch_a}",
        headers={**ha, "Idempotency-Key": f"la1-{uuid4()}"},
    )
    assert load1.status_code == 200
    assert load1.json()["loaded"] is True

    # Idempotent second load with a fresh key reports already_loaded=True.
    load2 = client.post(
        f"/v1/admin/sample-data?change_id={ch_a}",
        headers={**ha, "Idempotency-Key": f"la2-{uuid4()}"},
    )
    assert load2.status_code == 200
    assert load2.json()["already_loaded"] is True

    # GET /v1/changes/{id}/overview: returns all sections, < 500 KB, < 3.0s warm.
    t0 = time.perf_counter()
    ov_res = client.get(f"/v1/changes/{ch_a}/overview", headers=ha)
    elapsed = time.perf_counter() - t0
    assert ov_res.status_code == 200
    assert elapsed < 3.0
    ov = ov_res.json()
    assert len(json.dumps(ov).encode("utf-8")) < 500_000
    assert ov["has_sample_data"] is True
    assert ov["coordination"]["denied_attempts"] >= 2
    assert ov["decision"]["validity"] == "invalid"
    assert ov["impact"]["hidden_dependency_count"] >= 1
    assert ov["impact"]["new_violation_count"] >= 1
    assert ov["requirements"]["counts"]["traced"] == 1
    assert ov["requirements"]["counts"]["gap"] == 1
    assert ov["requirements"]["counts"]["ambiguous"] == 1
    assert len(ov["releases"]) == 1
    assert ov["releases"][0]["rollback"]["irreversible_count"] >= 1

    # Remove sample data on Tenant A: removes ONLY sample rows, preserves real evidence & Tenant B.
    rem = client.delete(
        f"/v1/admin/sample-data?change_id={ch_a}",
        headers={**ha, "Idempotency-Key": f"ra-{uuid4()}"},
    )
    assert rem.status_code == 200
    assert rem.json()["removed"] is True

    ov_after = client.get(f"/v1/changes/{ch_a}/overview", headers=ha).json()
    assert ov_after["has_sample_data"] is False
    assert ov_after["decision"] is None
    assert ov_after["impact"] is None

    # Real evidence on Tenant A is completely untouched, and audit chain still verifies ok=True!
    with tenant_transaction(app_engine, tenant_a) as conn:
        still_there = conn.execute(
            text("SELECT excerpt FROM evidence WHERE id = :eid AND valid_until IS NULL"),
            {"eid": real_ev_id},
        ).scalar_one_or_none()
        assert still_there == "Real untouched Jira issue text."
        chain = verify_chain(conn, tenant_a)
        assert chain.ok is True

    # Tenant B's sample data is completely untouched!
    ov_b = client.get(f"/v1/changes/{ch_b}/overview", headers=hb).json()
    assert ov_b["has_sample_data"] is True
