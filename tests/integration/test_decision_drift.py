"""Integration tests: drift scenarios, idempotency, concurrency, events, versioning, readiness."""

from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from unittest.mock import patch
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import Engine, text
from sqlalchemy.exc import ProgrammingError

from services.api.auth import JwksCache, get_db_engine, get_jwks_cache
from services.api.config import Settings, get_settings
from services.api.db import tenant_transaction
from services.api.decisions import evaluate_decision, record_observation
from services.api.main import app
from services.api.worker import process_one_job
from tests.conftest import (
    APP_ID,
    JWKS_URL,
    TEST_DATABASE_URL,
    make_fit_token,
    make_jwks_transport,
    unique_tenant_claims,
)


@pytest.fixture
def dec_client(app_engine: Engine) -> Iterator[TestClient]:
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


def _create_change(client: TestClient, fit: str, key: str = "KAN-1") -> tuple[str, UUID]:
    r = client.post(
        "/v1/changes",
        headers={"Authorization": f"Bearer {fit}", "Idempotency-Key": f"c-{uuid4().hex}"},
        json={"source_type": "jira_issue", "source_external_id": key},
    )
    assert r.status_code == 201, r.text
    return r.json()["id"], UUID(r.json()["tenant_id"])


def test_drift_scenarios_idempotent_reeval_and_deduplicated_tasks(
    dec_client: TestClient, app_engine: Engine
) -> None:
    """Groups 3 & 4: Jira status change, Confluence version change, attestation expiry,
    deduplicated reassessment task, and idempotent re-evaluation."""
    c, i = unique_tenant_claims("drift-all")
    fit = make_fit_token(cloud_id=c, installation_id=i)
    h = {"Authorization": f"Bearer {fit}"}
    chg_id, tenant_id = _create_change(dec_client, fit, "KAN-10")
    now = datetime.now(UTC)

    with tenant_transaction(app_engine, tenant_id) as conn:
        record_observation(
            conn,
            tenant_id=tenant_id,
            source_type="jira_issue",
            source_external_id="KAN-2",
            obs_key="jira_status",
            observed_value={"status": "Done"},
            source_origin="refresh",
            observed_at=now,
        )
        record_observation(
            conn,
            tenant_id=tenant_id,
            source_type="confluence_page",
            source_external_id="9901",
            obs_key="source_version",
            observed_value={"source_version": "1", "content_hash": "h1"},
            source_origin="refresh",
            source_version="1",
            observed_at=now,
        )
        record_observation(
            conn,
            tenant_id=tenant_id,
            source_type="manual_attestation",
            source_external_id=chg_id,
            obs_key="sec_review",
            observed_value={"attested": True},
            source_origin="manual",
            observed_at=now,
            expires_at=now + timedelta(hours=1),
            recorded_by="human-1",
        )

    created = dec_client.post(
        f"/v1/changes/{chg_id}/decisions",
        headers={**h, "Idempotency-Key": f"dec-{uuid4().hex}"},
        json={
            "verdict": "go",
            "rationale": "Ready to roll out",
            "conditions": [
                {
                    "key": "kan2_done",
                    "type": "jira_issue_status",
                    "params": {"issue_key": "KAN-2", "allowed_statuses": ["Done"]},
                },
                {
                    "key": "page_v1",
                    "type": "source_version_unchanged",
                    "params": {"source_type": "confluence_page", "source_external_id": "9901"},
                },
                {
                    "key": "sec_att",
                    "type": "manual_attestation",
                    "params": {"key": "sec_review"},
                },
            ],
        },
    )
    assert created.status_code == 201, created.text
    dec_id = created.json()["id"]
    assert created.json()["validity"] == "valid"

    # Group 4: Idempotent re-evaluation with no new observations creates 0 new rows.
    with tenant_transaction(app_engine, tenant_id) as conn:
        v_before = conn.execute(
            text("SELECT COUNT(*) FROM decision_validity WHERE decision_id = :d"),
            {"d": UUID(dec_id)},
        ).scalar_one()
    dec_client.post(f"/v1/decisions/{dec_id}/reassess", headers=h)
    with tenant_transaction(app_engine, tenant_id) as conn:
        v_after = conn.execute(
            text("SELECT COUNT(*) FROM decision_validity WHERE decision_id = :d"),
            {"d": UUID(dec_id)},
        ).scalar_one()
        assert v_after == v_before

    # Drift: Jira status changes Done -> In Progress via event changelog -> invalid + 1 task!
    ev_jira = {
        "eventId": f"ev-{uuid4().hex}",
        "eventType": "avi:jira:updated:issue",
        "timestamp": "1733800000000",
        "issue": {"id": "2", "key": "KAN-2", "fields": {"updated": "2026-12-10T01:00:00Z"}},
        "changelog": {
            "items": [{"field": "status", "fromString": "Done", "toString": "In Progress"}]
        },
    }
    assert dec_client.post("/v1/events/forge", headers=h, json=ev_jira).status_code == 202
    while process_one_job(app_engine, "drift-worker"):
        pass

    after = dec_client.get(f"/v1/changes/{chg_id}/decisions", headers=h).json()["current"]
    assert after["validity"] == "invalid"
    assert after["verdict"] == "go"  # system NEVER changes verdict!
    assert any(
        e["condition"] == "kan2_done" and e["to"] == "violated" for e in after["explanation"]
    )
    open_tasks = [t for t in after["reassessment_tasks"] if t["status"] == "open"]
    assert len(open_tasks) == 1

    # Second drift (Confluence version 1 -> 2) does NOT duplicate the open reassessment task!
    ev_conf = {
        "eventId": f"ev-{uuid4().hex}",
        "eventType": "avi:confluence:updated:page",
        "eventCreatedDate": "2026-12-10T01:05:00Z",
        "content": {"id": "9901", "version": {"number": 2}},
    }
    assert dec_client.post("/v1/events/forge", headers=h, json=ev_conf).status_code == 202
    while process_one_job(app_engine, "drift-worker"):
        pass

    after2 = dec_client.get(f"/v1/changes/{chg_id}/decisions", headers=h).json()["current"]
    assert len([t for t in after2["reassessment_tasks"] if t["status"] == "open"]) == 1

    # Attestation expiry (evaluating at now + 2h flips sec_att to unknown).
    with tenant_transaction(app_engine, tenant_id) as conn:
        evaluate_decision(
            conn,
            tenant_id=tenant_id,
            decision_id=UUID(dec_id),
            trigger_source="schedule",
            now=now + timedelta(hours=2),
        )
    after3 = dec_client.get(f"/v1/changes/{chg_id}/decisions", headers=h).json()["current"]
    sec_cond = next(c for c in after3["conditions"] if c["key"] == "sec_att")
    assert sec_cond["result"] == "unknown"


def test_concurrent_reevaluations_and_no_older_overwrite(
    dec_client: TestClient, app_engine: Engine
) -> None:
    """Group 5: Parallel workers evaluating one decision record exactly 1 transition;
    older timestamp never overwrites a newer evaluation."""
    c, i = unique_tenant_claims("conc-eval")
    fit = make_fit_token(cloud_id=c, installation_id=i)
    h = {"Authorization": f"Bearer {fit}"}
    chg_id, tenant_id = _create_change(dec_client, fit, "KAN-11")
    now = datetime.now(UTC)

    with tenant_transaction(app_engine, tenant_id) as conn:
        record_observation(
            conn,
            tenant_id=tenant_id,
            source_type="jira_issue",
            source_external_id="KAN-11",
            obs_key="jira_status",
            observed_value={"status": "Done"},
            source_origin="refresh",
            observed_at=now,
        )

    dec_id = UUID(
        dec_client.post(
            f"/v1/changes/{chg_id}/decisions",
            headers={**h, "Idempotency-Key": f"d-{uuid4().hex}"},
            json={
                "verdict": "go",
                "rationale": "Concurrent test",
                "conditions": [
                    {
                        "key": "k11",
                        "type": "jira_issue_status",
                        "params": {"issue_key": "KAN-11", "allowed_statuses": ["Done"]},
                    }
                ],
            },
        ).json()["id"]
    )

    # Flip observation to In Progress, then run 10 parallel evaluators simultaneously.
    with tenant_transaction(app_engine, tenant_id) as conn:
        record_observation(
            conn,
            tenant_id=tenant_id,
            source_type="jira_issue",
            source_external_id="KAN-11",
            obs_key="jira_status",
            observed_value={"status": "In Progress"},
            source_origin="event",
            observed_at=now + timedelta(seconds=5),
        )

    eval_time = now + timedelta(seconds=10)

    def _run_one(_idx: int) -> bool:
        with tenant_transaction(app_engine, tenant_id) as conn:
            res = evaluate_decision(
                conn,
                tenant_id=tenant_id,
                decision_id=dec_id,
                trigger_source="event",
                now=eval_time,
            )
            return bool(res["changed"])

    with ThreadPoolExecutor(max_workers=10) as pool:
        changes = list(pool.map(_run_one, range(10)))

    assert changes.count(True) == 1

    # Older evaluation timestamp MUST NOT overwrite newer evaluation.
    with tenant_transaction(app_engine, tenant_id) as conn:
        older = evaluate_decision(
            conn,
            tenant_id=tenant_id,
            decision_id=dec_id,
            trigger_source="schedule",
            now=now - timedelta(minutes=5),
        )
        assert older["changed"] is False


def test_event_path_marks_stale_and_flips_potentially_stale_with_zero_atlassian_calls(
    dec_client: TestClient, app_engine: Engine
) -> None:
    """Group 6: Non-status Jira event marks evidence stale -> worker flips decision to
    potentially_stale with ZERO outbound Atlassian HTTP calls."""
    c, i = unique_tenant_claims("evt-nohttp")
    fit = make_fit_token(cloud_id=c, installation_id=i)
    h = {"Authorization": f"Bearer {fit}"}
    chg_id, tenant_id = _create_change(dec_client, fit, "KAN-12")
    now = datetime.now(UTC)

    with tenant_transaction(app_engine, tenant_id) as conn:
        ev_id = conn.execute(
            text(
                "INSERT INTO evidence (tenant_id, source_type, source_external_id, "
                "content_hash, excerpt, observed_at, valid_from, evidence_type, "
                "provenance, last_verified_at, sync_status) "
                "VALUES (:t, 'jira_issue', 'KAN-12', 'h1', 'ex', :now, :now, "
                "'direct_observation', '{\"status\":\"Done\"}'::jsonb, :now, 'fresh') RETURNING id"
            ),
            {"t": tenant_id, "now": now},
        ).scalar_one()
        conn.execute(
            text(
                "INSERT INTO change_evidence (tenant_id, change_id, evidence_id) "
                "VALUES (:t, :c, :e)"
            ),
            {"t": tenant_id, "c": UUID(chg_id), "e": ev_id},
        )

    dec_resp = dec_client.post(
        f"/v1/changes/{chg_id}/decisions",
        headers={**h, "Idempotency-Key": f"d-{uuid4().hex}"},
        json={
            "verdict": "go",
            "rationale": "Event test",
            "conditions": [
                {"key": "fresh24", "type": "evidence_fresh", "params": {"max_age_hours": 24}}
            ],
        },
    )
    assert dec_resp.json()["validity"] == "valid"

    with patch(
        "services.api.atlassian.HttpAtlassianClient._get_json",
        side_effect=AssertionError("No Atlassian API call allowed!"),
    ):
        ev = {
            "eventId": f"ev-{uuid4().hex}",
            "eventType": "avi:jira:updated:issue",
            "timestamp": "1733800001000",
            "issue": {"id": "12", "key": "KAN-12", "fields": {"updated": "2026-12-10T02:00:00Z"}},
            "changelog": {"items": [{"field": "description"}]},
        }
        assert dec_client.post("/v1/events/forge", headers=h, json=ev).status_code == 202
        while process_one_job(app_engine, "nohttp-worker"):
            pass

    cur = dec_client.get(f"/v1/changes/{chg_id}/decisions", headers=h).json()["current"]
    assert cur["validity"] == "potentially_stale"


def test_versioning_supersede_if_version_and_history_immutability(
    dec_client: TestClient, app_engine: Engine
) -> None:
    """Group 7: supersede requires matching if_version; history tables immutable for odin_app."""
    c, i = unique_tenant_claims("ver-immut")
    fit = make_fit_token(cloud_id=c, installation_id=i)
    h = {"Authorization": f"Bearer {fit}"}
    chg_id, tenant_id = _create_change(dec_client, fit, "KAN-13")

    d1 = dec_client.post(
        f"/v1/changes/{chg_id}/decisions",
        headers={**h, "Idempotency-Key": f"d1-{uuid4().hex}"},
        json={"verdict": "go", "rationale": "v1", "conditions": []},
    ).json()

    # Stale if_version=99 -> 409 stale_fencing_token.
    bad_sup = dec_client.post(
        f"/v1/decisions/{d1['id']}/supersede",
        headers={**h, "Idempotency-Key": f"s-bad-{uuid4().hex}"},
        json={"if_version": 99, "verdict": "hold", "rationale": "v2", "conditions": []},
    )
    assert bad_sup.status_code == 409
    assert bad_sup.json()["error"]["code"] == "stale_fencing_token"

    # Valid if_version=1 -> creates v2.
    d2 = dec_client.post(
        f"/v1/decisions/{d1['id']}/supersede",
        headers={**h, "Idempotency-Key": f"s-ok-{uuid4().hex}"},
        json={"if_version": 1, "verdict": "hold", "rationale": "v2", "conditions": []},
    )
    assert d2.status_code == 201
    assert d2.json()["version"] == 2
    assert d2.json()["verdict"] == "hold"

    # History / immutable tables reject UPDATE & DELETE as odin_app.
    with pytest.raises(ProgrammingError):
        with tenant_transaction(app_engine, tenant_id) as conn:
            conn.execute(
                text("UPDATE decision SET verdict = 'go' WHERE id = :id"),
                {"id": UUID(d2.json()["id"])},
            )
    for tbl in (
        "decision_condition",
        "condition_evaluation",
        "decision_validity",
        "readiness_assessment",
    ):
        with pytest.raises(ProgrammingError):
            with tenant_transaction(app_engine, tenant_id) as conn:
                conn.execute(text(f"DELETE FROM {tbl}"))  # noqa: S608


def test_release_readiness_dimensions_and_irreversible_rollback_exception(
    dec_client: TestClient, app_engine: Engine
) -> None:
    """Group 10: Separate dimensions (never one score), ready=False on unknown or irreversible
    rollback until human rollback_exception approval is recorded."""
    c, i = unique_tenant_claims("rel-ready")
    fit = make_fit_token(cloud_id=c, installation_id=i)
    h = {"Authorization": f"Bearer {fit}"}
    chg_id, tenant_id = _create_change(dec_client, fit, "KAN-14")
    now = datetime.now(UTC)

    # Seed passing test_result evidence + valid Go decision.
    with tenant_transaction(app_engine, tenant_id) as conn:
        ev_id = conn.execute(
            text(
                "INSERT INTO evidence (tenant_id, source_type, source_external_id, "
                "content_hash, excerpt, observed_at, valid_from, evidence_type, "
                "confidence, provenance, last_verified_at, sync_status) "
                "VALUES (:t, 'ci', 'run-1', 'h', 'pass', :now, :now, 'test_result', "
                "0.95, '{\"passed\": true}'::jsonb, :now, 'fresh') RETURNING id"
            ),
            {"t": tenant_id, "now": now},
        ).scalar_one()
        conn.execute(
            text(
                "INSERT INTO change_evidence (tenant_id, change_id, evidence_id) "
                "VALUES (:t, :c, :e)"
            ),
            {"t": tenant_id, "c": UUID(chg_id), "e": ev_id},
        )

    dec_client.post(
        f"/v1/changes/{chg_id}/decisions",
        headers={**h, "Idempotency-Key": f"d-{uuid4().hex}"},
        json={
            "verdict": "go",
            "rationale": "Go",
            "conditions": [{"key": "tests", "type": "test_result_pass", "params": {}}],
        },
    )

    rel_id = dec_client.post(
        "/v1/releases",
        headers={**h, "Idempotency-Key": f"rel-{uuid4().hex}"},
        json={"change_id": chg_id, "version_label": "v1.2.0"},
    ).json()["id"]

    # Before rollback analysis -> unknown -> ready MUST be False!
    r0 = dec_client.get(f"/v1/releases/{rel_id}/readiness", headers=h).json()
    assert r0["dimensions"]["ready"] is False
    assert r0["dimensions"]["unknown_count"] >= 1
    assert "score" not in r0["dimensions"]  # NEVER merged into one score!

    # Run irreversible rollback analysis -> blocker created + rollback_exception approval pending!
    rb = dec_client.post(
        f"/v1/releases/{rel_id}/rollback-analysis",
        headers={**h, "Idempotency-Key": f"rb-{uuid4().hex}"},
        json={"sql_text": "DROP TABLE legacy_tokens;"},
    ).json()
    assert rb["classification"] == "irreversible"
    exc_app_id = rb["rollback_exception_approval_id"]
    assert exc_app_id is not None

    r1 = dec_client.get(f"/v1/releases/{rel_id}/readiness", headers=h).json()
    assert r1["dimensions"]["ready"] is False
    assert r1["dimensions"]["blocker_count"] == 1

    # Human approves the rollback_exception -> ready flips True!
    assert (
        dec_client.post(
            f"/v1/approvals/{exc_app_id}/decide",
            headers={**h, "Idempotency-Key": f"app-{uuid4().hex}"},
            json={"decision": "approved", "reason": "Full DB snapshot verified"},
        ).status_code
        == 200
    )
    r2 = dec_client.get(f"/v1/releases/{rel_id}/readiness", headers=h).json()
    assert r2["dimensions"]["ready"] is True
    assert r2["dimensions"]["blocker_count"] == 0
    assert r2["dimensions"]["unknown_count"] == 0
