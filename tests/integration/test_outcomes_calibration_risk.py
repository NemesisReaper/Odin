"""Integration & security tests for Step 10: predictions, outcome verification,
calibration, risk radar, lessons, review priority, debt propagation, and RLS.
"""

import json
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from odin_evidence.audit import verify_chain
from sqlalchemy import Engine, text
from sqlalchemy.exc import SQLAlchemyError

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


def test_outcomes_verification_lessons_radar_acceptance_expiry_and_calibration(
    app_engine: Engine,
) -> None:
    client = _make_client(app_engine)
    c, i = unique_tenant_claims("s10-flow")
    fit_u1 = make_fit_token(cloud_id=c, installation_id=i, principal="human-1")
    fit_u2 = make_fit_token(cloud_id=c, installation_id=i, principal="human-2")
    h1 = {"Authorization": f"Bearer {fit_u1}"}
    h2 = {"Authorization": f"Bearer {fit_u2}"}

    tenant_id = UUID(client.get("/v1/whoami", headers=h1).json()["tenant"]["id"])
    ch_id = UUID(
        client.post(
            "/v1/changes",
            headers={**h1, "Idempotency-Key": f"ch-{uuid4()}"},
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

    # Create release & compute readiness -> writes immutable release_prediction.
    rel_res = client.post(
        "/v1/releases",
        headers={**h1, "Idempotency-Key": f"rel-{uuid4()}"},
        json={"change_id": str(ch_id), "version_label": "v2.0.0"},
    )
    assert rel_res.status_code == 201
    rel_id = rel_res.json()["id"]

    rd_res = client.get(f"/v1/releases/{rel_id}/readiness", headers=h1)
    assert rd_res.status_code == 200
    pred = rd_res.json()["prediction"]
    assert pred is not None
    assert pred["label"] == "rule-based heuristic, not a statistical model"

    # Immutability: UPDATE on release_prediction via odin_app MUST fail.
    with pytest.raises(SQLAlchemyError), tenant_transaction(app_engine, tenant_id) as conn:
        conn.execute(
            text("UPDATE release_prediction SET risk_band = 'low' WHERE id = :pid"),
            {"pid": pred["id"]},
        )

    # Report incident outcome as human-1.
    occ = (datetime.now(UTC) + timedelta(seconds=5)).isoformat()
    out_res = client.post(
        f"/v1/releases/{rel_id}/outcomes",
        headers={**h1, "Idempotency-Key": f"out-{uuid4()}"},
        json={
            "outcome_type": "incident",
            "severity": "high",
            "occurred_at": occ,
            "notes": "Latency spike",
        },
    )
    assert out_res.status_code == 201
    out_id = out_res.json()["id"]
    assert out_res.json()["status"] == "reported"

    # Same human trying to verify immediately -> 403 permission_denied (cool-off enforced).
    self_ver = client.post(
        f"/v1/outcomes/{out_id}/verify",
        headers={**h1, "Idempotency-Key": f"v1-{uuid4()}"},
    )
    assert self_ver.status_code == 403

    # Different human verifies -> verified + lesson_candidate created!
    ver_res = client.post(
        f"/v1/outcomes/{out_id}/verify",
        headers={**h2, "Idempotency-Key": f"v2-{uuid4()}"},
    )
    assert ver_res.status_code == 200
    assert ver_res.json()["outcome"]["status"] == "verified"
    cands = ver_res.json()["lesson_candidates_created"]
    assert len(cands) == 1

    # Human approves lesson candidate into memory_record.
    app_res = client.post(
        f"/v1/lessons/{cands[0]['id']}/approve",
        headers={**h2, "Idempotency-Key": f"app-{uuid4()}"},
        json={"component": "auth-service"},
    )
    assert app_res.status_code == 200
    assert app_res.json()["status"] == "active"

    # Calibration with n=1 (< MIN_CALIBRATION_N=10) returns "insufficient data".
    cal = client.get("/v1/calibration", headers=h1).json()
    assert cal["total_verified_pairs"] == 1
    assert all(b["status"] == "insufficient data" for pol in cal["policies"] for b in pol["bands"])

    # Risk radar: separate dimensions, NO combined score field; accepted-risk expiry reopens item.
    client.post(
        f"/v1/changes/{ch_id}/requirements/refresh",
        headers={**h1, "Idempotency-Key": f"req-{uuid4()}"},
    )
    radar = client.get(f"/v1/changes/{ch_id}/risk", headers=h1).json()
    assert "score" not in radar
    assert len(radar["items"]) >= 1
    item0 = radar["items"][0]
    assert "score" not in item0
    assert {"severity", "likelihood_band", "evidence_confidence", "freshness"} <= set(item0.keys())

    # Accept risk with an ALREADY-EXPIRED timestamp -> next radar query reopens it to 'open'!
    past_exp = (datetime.now(UTC) - timedelta(minutes=5)).isoformat()
    acc = client.post(
        f"/v1/risk-items/{item0['id']}/accept",
        headers={**h1, "Idempotency-Key": f"acc-{uuid4()}"},
        json={"rationale": "Temporary acceptance", "expires_at": past_exp},
    )
    assert acc.status_code == 200
    radar_reopened = client.get(f"/v1/changes/{ch_id}/risk", headers=h1).json()
    reopened = next(i for i in radar_reopened["items"] if i["id"] == item0["id"])
    assert reopened["status"] == "open"

    # Overview includes risk_radar & review_priority summaries and stays < 500 KB.
    ov = client.get(f"/v1/changes/{ch_id}/overview", headers=h1).json()
    assert len(json.dumps(ov).encode("utf-8")) < 500_000
    assert "risk_radar" in ov
    assert "review_priority" in ov

    with tenant_transaction(app_engine, tenant_id) as conn:
        assert verify_chain(conn, tenant_id).ok is True


def test_step10_authz_rejects_agents_and_enforces_cross_tenant_rls(
    app_engine: Engine,
) -> None:
    client = _make_client(app_engine)
    c1, i1 = unique_tenant_claims("s10-sec-a")
    fit_a = make_fit_token(cloud_id=c1, installation_id=i1)

    c2, i2 = unique_tenant_claims("s10-sec-b")
    fit_b = make_fit_token(cloud_id=c2, installation_id=i2)
    hb = {"Authorization": f"Bearer {fit_b}"}

    ex = _bootstrap_execution(
        client, fit=fit_a, agent_name="s10-agent", allowed_paths=["services/**"]
    )
    change_id = ex["change_id"]
    agent_h = {"Authorization": f"Bearer {ex['token']}"}

    # Agent tokens MUST be rejected on all human Step 10 endpoints.
    assert client.get(f"/v1/changes/{change_id}/risk", headers=agent_h).status_code in (401, 403)
    assert client.get("/v1/calibration", headers=agent_h).status_code in (401, 403)
    assert client.get(f"/v1/changes/{change_id}/review-priority", headers=agent_h).status_code in (
        401,
        403,
    )
    assert client.get("/v1/debt-propagation", headers=agent_h).status_code in (401, 403)
    assert client.post(
        f"/v1/lessons/{uuid4()}/approve",
        headers={**agent_h, "Idempotency-Key": f"k-{uuid4()}"},
        json={},
    ).status_code in (401, 403)

    # Cross-tenant isolation: Tenant B sees zero risk items from Tenant A.
    b_risk = client.get(f"/v1/changes/{change_id}/risk", headers=hb).json()
    assert b_risk["items"] == []


def test_risk_radar_and_overview_default_to_real_only_and_label_sample_counts(
    app_engine: Engine,
) -> None:
    client = _make_client(app_engine)
    cloud, inst = unique_tenant_claims("s10-radar-sep")
    fit = make_fit_token(cloud_id=cloud, installation_id=inst, principal="human-radar")
    headers = {"Authorization": f"Bearer {fit}"}

    ch_res = client.post(
        "/v1/changes",
        headers={**headers, "Idempotency-Key": f"ch-{uuid4()}"},
        json={"source_type": "jira_issue", "source_external_id": "KAN-1"},
    )
    ch_id = ch_res.json()["id"]
    tenant_id = UUID(client.get("/v1/whoami", headers=headers).json()["tenant"]["id"])

    # Seed one real Jira evidence (produces real ambiguity finding -> real risk item)
    # AND one [SAMPLE] finding + [SEEDED-OUTCOME] irreversible release (-> sample risk items).
    _seed_jira_evidence(
        app_engine,
        tenant_id=tenant_id,
        change_id=UUID(ch_id),
        issue_key="KAN-1",
        excerpt=KAN1_V1,
        source_version="v1",
    )
    client.post(
        f"/v1/changes/{ch_id}/requirements/refresh",
        headers={**headers, "Idempotency-Key": f"req-{uuid4()}"},
    )
    with tenant_transaction(app_engine, tenant_id) as conn:
        conn.execute(
            text(
                "INSERT INTO finding (tenant_id, change_id, rule_id, severity, status, source, "
                "title, fingerprint) VALUES (:t, :c, 'sample_rule', 'high', 'open', 'sample', "
                "'[SAMPLE] Demo architecture violation', :fp)"
            ),
            {"t": tenant_id, "c": UUID(ch_id), "fp": f"sample-fp-{uuid4()}"},
        )
        conn.execute(
            text(
                "INSERT INTO release (tenant_id, change_id, version_label, status, created_by, "
                "rollback_analysis) VALUES (:t, :c, '[SEEDED-OUTCOME] v9.9.9', 'draft', "
                "'demo-user', CAST('{\"irreversible_count\": 1}' AS jsonb))"
            ),
            {"t": tenant_id, "c": UUID(ch_id)},
        )

    # Default risk radar: real items only; sample counts reported separately & labelled.
    radar = client.get(f"/v1/changes/{ch_id}/risk", headers=headers).json()
    assert radar["include_sample"] is False
    assert len(radar["items"]) >= 1
    assert all(not i["is_seeded"] and not i["is_sample"] for i in radar["items"])
    assert radar["counts"]["open"] == len(radar["items"])
    assert radar["sample_counts"]["total"] >= 2
    assert radar["sample_counts"]["open"] >= 2
    assert "demo/sample" in radar["sample_counts"]["label"]

    # Overview summary also defaults to real counts and labels sample_counts separately.
    ov = client.get(f"/v1/changes/{ch_id}/overview", headers=headers).json()
    assert ov["risk_radar"]["include_sample"] is False
    assert ov["risk_radar"]["counts"]["open"] == radar["counts"]["open"]
    assert ov["risk_radar"]["sample_counts"]["total"] == radar["sample_counts"]["total"]
    assert "demo/sample" in ov["risk_radar"]["sample_counts"]["label"]

    # Explicit include_sample=true returns both real and sample items.
    radar_all = client.get(f"/v1/changes/{ch_id}/risk?include_sample=true", headers=headers).json()
    assert radar_all["include_sample"] is True
    assert any(i["is_sample"] for i in radar_all["items"])
    assert any(not i["is_sample"] for i in radar_all["items"])


def test_demo_outcome_flags_all_rows_and_reset_preserves_real_data(
    app_engine: Engine,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from scripts import demo_outcome
    from tests.conftest import TEST_MIGRATION_DATABASE_URL

    client = _make_client(app_engine)
    cloud, inst = unique_tenant_claims("s10-demo-reset")
    fit = make_fit_token(cloud_id=cloud, installation_id=inst, principal="human-real")
    headers = {"Authorization": f"Bearer {fit}"}

    ch_res = client.post(
        "/v1/changes",
        headers={**headers, "Idempotency-Key": f"ch-{uuid4()}"},
        json={"source_type": "jira_issue", "source_external_id": "KAN-1"},
    )
    ch_id = UUID(ch_res.json()["id"])
    tenant_id = UUID(client.get("/v1/whoami", headers=headers).json()["tenant"]["id"])

    # Create REAL Jira evidence and a REAL human Go decision on KAN-1.
    _seed_jira_evidence(
        app_engine,
        tenant_id=tenant_id,
        change_id=ch_id,
        issue_key="KAN-1",
        excerpt=KAN1_V1,
        source_version="v1",
    )
    dec_res = client.post(
        f"/v1/changes/{ch_id}/decisions",
        headers={**headers, "Idempotency-Key": f"dec-{uuid4()}"},
        json={
            "verdict": "go",
            "rationale": "Real production decision",
            "conditions": [
                {"key": "fresh", "type": "evidence_fresh", "params": {"max_age_hours": 48}}
            ],
        },
    )
    assert dec_res.status_code == 201
    real_dec_id = dec_res.json()["id"]

    # Run demo_outcome against odin_test.
    monkeypatch.setenv("DATABASE_URL", TEST_DATABASE_URL)
    monkeypatch.setenv("OWNER_DATABASE_URL", TEST_MIGRATION_DATABASE_URL)
    rc = demo_outcome.run_demo(
        cloud_id=cloud, environment="DEVELOPMENT", issue_key="KAN-1", reset=False
    )
    assert rc == 0

    # Verify every row created by demo_outcome carries is_seeded=true.
    with tenant_transaction(app_engine, tenant_id) as conn:
        assert (
            conn.execute(
                text(
                    "SELECT COUNT(*) FROM release_prediction "
                    "WHERE change_id = :c AND is_seeded = true"
                ),
                {"c": ch_id},
            ).scalar_one()
            >= 13
        )
        assert (
            conn.execute(
                text(
                    "SELECT COUNT(*) FROM release_outcome WHERE change_id = :c AND is_seeded = true"
                ),
                {"c": ch_id},
            ).scalar_one()
            >= 13
        )
        assert (
            conn.execute(
                text(
                    "SELECT COUNT(*) FROM lesson_candidate "
                    "WHERE change_id = :c AND is_seeded = true"
                ),
                {"c": ch_id},
            ).scalar_one()
            >= 1
        )
        assert (
            conn.execute(
                text(
                    "SELECT COUNT(*) FROM memory_record WHERE change_id = :c AND is_seeded = true"
                ),
                {"c": ch_id},
            ).scalar_one()
            >= 1
        )
        assert (
            conn.execute(
                text("SELECT COUNT(*) FROM risk_item WHERE change_id = :c AND is_seeded = true"),
                {"c": ch_id},
            ).scalar_one()
            >= 1
        )

    # Also verify calibration API with include_seeded=true NEVER returns a rate or "calibrated".
    cal_seeded = client.get("/v1/calibration?include_seeded=true", headers=headers).json()
    assert (
        cal_seeded["seeded_disclaimer"]
        == "illustrative, seeded; not evidence of predictive accuracy"
    )
    for pol in cal_seeded["policies"]:
        for b in pol["bands"]:
            assert b["adverse_rate"] is None
            assert b["status"] != "calibrated"

    # Run reset and verify all demo rows are gone while real evidence & decision remain intact.
    rc_reset = demo_outcome.run_demo(
        cloud_id=cloud, environment="DEVELOPMENT", issue_key="KAN-1", reset=True
    )
    assert rc_reset == 0

    with tenant_transaction(app_engine, tenant_id) as conn:
        for tbl in (
            "release_prediction",
            "release_outcome",
            "lesson_candidate",
            "memory_record",
            "risk_item",
        ):
            cnt = conn.execute(
                text(f"SELECT COUNT(*) FROM {tbl} WHERE is_seeded = true")  # noqa: S608
            ).scalar_one()
            assert cnt == 0, f"Expected 0 seeded rows in {tbl} after reset, got {cnt}"

        # Real evidence and real decision MUST be untouched.
        assert (
            conn.execute(
                text("SELECT COUNT(*) FROM change_evidence WHERE change_id = :c"),
                {"c": ch_id},
            ).scalar_one()
            >= 1
        )
        assert (
            conn.execute(
                text("SELECT COUNT(*) FROM decision WHERE id = :d"),
                {"d": UUID(real_dec_id)},
            ).scalar_one()
            == 1
        )
