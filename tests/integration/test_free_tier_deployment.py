"""Integration & security tests for Step 9: free-tier single-process mode, Neon roles,
DB-free /health, Render config, and event 503/redelivery resilience.
"""

import time
from pathlib import Path
from unittest.mock import MagicMock
from uuid import uuid4

import yaml
from fastapi.testclient import TestClient
from sqlalchemy import Engine, event, text
from sqlalchemy.exc import OperationalError

from services.api.auth import JwksCache, get_db_engine, get_jwks_cache
from services.api.config import Settings, get_settings, validate_production_settings
from services.api.inprocess_worker import InProcessWorker
from services.api.main import app
from tests.conftest import (
    APP_ID,
    JWKS_URL,
    TEST_DATABASE_URL,
    make_fit_token,
    make_jwks_transport,
    unique_tenant_claims,
)

ROOT = Path(__file__).resolve().parents[2]


def _make_client(engine: Engine, *, process_role: str = "api") -> TestClient:
    settings = Settings(
        database_url=TEST_DATABASE_URL,
        forge_app_id=APP_ID,
        forge_jwks_url=JWKS_URL,
        jwt_leeway_seconds=0,
        process_role=process_role,
        _env_file=None,
    )
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_jwks_cache] = lambda: JwksCache(transport=make_jwks_transport())
    app.dependency_overrides[get_db_engine] = lambda: engine
    return TestClient(app)


def test_health_get_and_head_issue_zero_db_queries(app_engine: Engine) -> None:
    """`/health` (GET and HEAD) MUST NOT touch Postgres so keep-alive pingers never wake Neon."""
    client = _make_client(app_engine)
    query_count = 0

    def _on_query(*_args, **_kwargs) -> None:
        nonlocal query_count
        query_count += 1

    event.listen(app_engine, "before_cursor_execute", _on_query)
    try:
        r_get = client.get("/health")
        r_head = client.head("/health")
    finally:
        event.remove(app_engine, "before_cursor_execute", _on_query)

    assert r_get.status_code == 200
    assert r_get.json() == {"status": "ok"}
    assert r_head.status_code == 200
    assert query_count == 0


def test_inprocess_worker_zero_idle_queries_and_ready_threshold(app_engine: Engine) -> None:
    """Between events and sweeps, `InProcessWorker` must issue ZERO DB queries."""
    worker = InProcessWorker(
        app_engine,
        sweep_interval_seconds=60.0,
        run_initial_sweep=True,
    )
    worker.start()
    try:
        assert worker.wait_initial_sweep(timeout=5.0) is True

        idle_queries = 0

        def _count_query(*_args, **_kwargs) -> None:
            nonlocal idle_queries
            idle_queries += 1

        event.listen(app_engine, "before_cursor_execute", _count_query)
        try:
            time.sleep(1.5)
        finally:
            event.remove(app_engine, "before_cursor_execute", _count_query)

        assert idle_queries == 0, f"Expected 0 idle DB queries, saw {idle_queries}"
    finally:
        worker.stop()

    # /ready threshold aligns with SWEEP_INTERVAL_SECONDS in PROCESS_ROLE=all mode.
    s_all = Settings(process_role="all", sweep_interval_seconds=900.0, _env_file=None)
    assert s_all.effective_worker_heartbeat_max_age_seconds >= 1410


def test_render_production_settings_accept_onrender_and_refuse_insecure() -> None:
    good = Settings(
        odin_env="production",
        process_role="all",
        forge_app_id=APP_ID,
        public_base_url="https://odin-api.onrender.com",
        database_url="postgresql+psycopg://odin_app:Str0ngRenderNeonPass!@ep-cool.us-east-1.aws.neon.tech/neondb?sslmode=require",
        metrics_token="a" * 32,
        _env_file=None,
    )
    assert validate_production_settings(good) == []

    for bad_url in (
        "http://odin-api.onrender.com",
        "https://localhost:8000",
        "https://demo-tunnel.trycloudflare.com",
    ):
        bad = good.model_copy(update={"public_base_url": bad_url})
        try:
            validate_production_settings(bad)
            raise AssertionError(f"Expected validation failure for {bad_url}")
        except RuntimeError:
            pass


def test_events_endpoint_returns_503_on_db_outage_and_redelivery_is_idempotent(
    app_engine: Engine,
) -> None:
    """When Neon/DB is unreachable, `/v1/events/forge` returns 503 quickly; redelivery dedupes."""
    c, i = unique_tenant_claims("s9-outage")
    fit = make_fit_token(cloud_id=c, installation_id=i)
    h = {"Authorization": f"Bearer {fit}"}
    payload = {
        "eventType": "avi:jira:updated:issue",
        "issue": {"key": "KAN-1", "fields": {"updated": "2026-12-14T00:00:00Z"}},
        "id": f"evt-{uuid4()}",
    }

    # 1. Simulate DB outage -> 503 source_unavailable (Forge will redeliver).
    broken_engine = MagicMock(spec=Engine)
    broken_engine.begin.side_effect = OperationalError("SELECT 1", {}, Exception("connection down"))
    broken_engine.connect.side_effect = OperationalError(
        "SELECT 1", {}, Exception("connection down")
    )
    client_down = _make_client(broken_engine)
    r_down = client_down.post("/v1/events/forge", headers=h, json=payload)
    assert r_down.status_code == 503
    assert r_down.json()["error"]["code"] == "source_unavailable"

    # 2. DB recovers; Forge redelivers the same event -> 202 enqueued, second -> 200 duplicate.
    client_up = _make_client(app_engine)
    r1 = client_up.post("/v1/events/forge", headers=h, json=payload)
    assert r1.status_code == 202
    assert r1.json()["status"] == "enqueued"

    r2 = client_up.post("/v1/events/forge", headers=h, json=payload)
    assert r2.status_code == 200
    assert r2.json()["status"] == "duplicate"


def test_check_roles_sql_verifies_odin_app_least_privilege(owner_engine: Engine) -> None:
    """`scripts/check_roles.sql` proves `odin_app` has no superuser/BYPASSRLS/transitive privs."""
    sql = (ROOT / "scripts" / "check_roles.sql").read_text(encoding="utf-8")
    with owner_engine.connect() as conn:
        conn.execute(text(sql))


def test_render_yaml_blueprint_structure_and_no_secrets() -> None:
    raw = (ROOT / "render.yaml").read_text(encoding="utf-8")
    data = yaml.safe_load(raw)
    services = data.get("services") or []
    assert len(services) == 1
    svc = services[0]
    assert svc["type"] == "web"
    assert svc["runtime"] == "docker"
    assert svc["plan"] == "free"
    assert svc["healthCheckPath"] == "/health"

    env_map = {e["key"]: e for e in svc.get("envVars", [])}
    assert env_map["PROCESS_ROLE"]["value"] == "all"
    assert env_map["ODIN_ENV"]["value"] == "production"
    # Secrets MUST be sync: false with no inline value.
    for secret_key in ("DATABASE_URL", "FORGE_APP_ID", "PUBLIC_BASE_URL", "METRICS_TOKEN"):
        assert env_map[secret_key].get("sync") is False
        assert "value" not in env_map[secret_key]
