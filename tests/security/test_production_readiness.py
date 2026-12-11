"""Productionization tests (Step 5): config refusal, rate limits, readiness, uninstall/deletion,
catalog-wide SECURITY DEFINER audit, sample-data idempotence, and prod-check negative cases.
"""

from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from odin_evidence.audit import AuditWriter, verify_chain
from sqlalchemy import Engine, text

from scripts.prod_check import check_compose_prod, check_database_prod, check_settings_prod
from services.api.agent_auth import generate_execution_token
from services.api.auth import JwksCache, get_db_engine, get_jwks_cache
from services.api.config import Settings, validate_production_settings
from services.api.db import provision_tenant, tenant_transaction
from services.api.main import app
from services.api.worker import process_one_job, record_worker_heartbeat
from tests.conftest import (
    APP_ID,
    JWKS_URL,
    TEST_DATABASE_URL,
    make_fit_token,
    make_jwks_transport,
    unique_tenant_claims,
)

REPO_ROOT = Path(__file__).resolve().parents[2]


def _make_valid_prod_settings(**overrides: object) -> Settings:
    base = {
        "odin_env": "production",
        "database_url": "postgresql+psycopg://odin_app:super-strong-prod-pass-99@db:5432/odin",
        "forge_app_id": APP_ID,
        "public_base_url": "https://odin.example-org.io",
        "metrics_token": "a-very-strong-metrics-token-123456",
        "rate_limit_enabled": True,
        "_env_file": None,
    }
    base.update(overrides)
    return Settings(**base)


@pytest.fixture
def prod_client(app_engine: Engine) -> TestClient:
    settings = Settings(
        database_url=TEST_DATABASE_URL,
        forge_app_id=APP_ID,
        forge_jwks_url=JWKS_URL,
        jwt_leeway_seconds=0,
        metrics_token="test-metrics-secret-123456",
        deletion_grace_period_days=0,
        _env_file=None,
    )
    cache = JwksCache(transport=make_jwks_transport())
    from services.api.config import get_settings

    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_jwks_cache] = lambda: cache
    app.dependency_overrides[get_db_engine] = lambda: app_engine
    yield TestClient(app)
    app.dependency_overrides.clear()


# ── 1. Production-mode refusal of dev defaults ───────────────────────────────


def test_production_mode_refuses_insecure_defaults_and_accepts_hardened_config() -> None:
    # Valid hardened production settings pass cleanly.
    assert validate_production_settings(_make_valid_prod_settings()) == []

    # Dev password refused.
    with pytest.raises(RuntimeError, match="DATABASE_URL password"):
        validate_production_settings(
            _make_valid_prod_settings(
                database_url="postgresql+psycopg://odin_app:change-me-locally@db:5432/odin"
            )
        )

    # Owner role refused.
    with pytest.raises(RuntimeError, match="least-privilege role 'odin_app'"):
        validate_production_settings(
            _make_valid_prod_settings(
                database_url="postgresql+psycopg://odin:super-strong-prod-pass-99@db:5432/odin"
            )
        )

    # localhost / trycloudflare / non-HTTPS refused.
    for bad_url in (
        "http://odin.example-org.io",
        "https://localhost:8443",
        "https://foo-bar.trycloudflare.com",
        "",
    ):
        with pytest.raises(RuntimeError, match="PUBLIC_BASE_URL"):
            validate_production_settings(_make_valid_prod_settings(public_base_url=bad_url))

    # Missing metrics token refused.
    with pytest.raises(RuntimeError, match="METRICS_TOKEN"):
        validate_production_settings(_make_valid_prod_settings(metrics_token=""))

    # Missing FORGE_APP_ID refused.
    with pytest.raises(RuntimeError, match="FORGE_APP_ID"):
        validate_production_settings(_make_valid_prod_settings(forge_app_id=""))

    # Disabled rate limits refused.
    with pytest.raises(RuntimeError, match="RATE_LIMIT_ENABLED"):
        validate_production_settings(_make_valid_prod_settings(rate_limit_enabled=False))


# ── 2. Rate limiting, security headers & request size caps ───────────────────


def test_rate_limiting_and_security_headers(app_engine: Engine) -> None:
    from services.api.config import get_settings

    tight_settings = Settings(
        database_url=TEST_DATABASE_URL,
        forge_app_id=APP_ID,
        forge_jwks_url=JWKS_URL,
        jwt_leeway_seconds=0,
        rate_limit_enabled=True,
        rate_limit_per_ip_per_minute=4,
        rate_limit_per_tenant_per_minute=3,
        request_max_bytes=512,
        _env_file=None,
    )
    cache = JwksCache(transport=make_jwks_transport())
    app.dependency_overrides[get_settings] = lambda: tight_settings
    app.dependency_overrides[get_jwks_cache] = lambda: cache
    app.dependency_overrides[get_db_engine] = lambda: app_engine
    try:
        client = TestClient(app)
        c, i = unique_tenant_claims("rl")
        fit = make_fit_token(cloud_id=c, installation_id=i)
        headers = {"Authorization": f"Bearer {fit}"}

        # First 3 requests succeed and carry security headers (and no wildcard CORS).
        for _ in range(3):
            r = client.get("/v1/whoami", headers=headers)
            assert r.status_code == 200
            assert r.headers["x-content-type-options"] == "nosniff"
            assert r.headers["x-frame-options"] == "DENY"
            assert r.headers.get("access-control-allow-origin") != "*"

        # 4th request exceeds per-tenant limit -> 429 rate_limited + Retry-After.
        r4 = client.get("/v1/whoami", headers=headers)
        assert r4.status_code == 429
        assert r4.json()["error"]["code"] == "rate_limited"
        assert "retry-after" in r4.headers

        # Oversized body -> 413 payload_too_large.
        r_big = client.post(
            "/v1/changes",
            headers={**headers, "Idempotency-Key": "big-1"},
            content="x" * 1024,
        )
        assert r_big.status_code == 413
        assert r_big.json()["error"]["code"] == "payload_too_large"
    finally:
        app.dependency_overrides.clear()


# ── 3. Catalog-wide SECURITY DEFINER audit (not a hard-coded list) ───────────


def test_every_security_definer_function_in_catalog_is_hardened(owner_engine: Engine) -> None:
    with owner_engine.connect() as conn:
        rows = (
            conn.execute(
                text(
                    """
                    SELECT p.oid, p.proname, p.proconfig,
                           has_function_privilege('public', p.oid, 'EXECUTE') AS public_exec
                    FROM pg_proc p
                    JOIN pg_namespace n ON n.oid = p.pronamespace
                    WHERE n.nspname = 'public' AND p.prosecdef = true
                    """
                )
            )
            .mappings()
            .all()
        )
    # Must discover multiple SECURITY DEFINER functions from catalog.
    names = {r["proname"] for r in rows}
    assert len(names) >= 6, f"Expected >=6 SECURITY DEFINER functions, found {names}"
    for r in rows:
        cfg = [c.replace(" ", "").lower() for c in (r["proconfig"] or [])]
        assert "search_path=public,pg_temp" in cfg, (
            f"SECURITY DEFINER function {r['proname']} missing fixed search_path: {cfg}"
        )
        assert r["public_exec"] is False, (
            f"SECURITY DEFINER function {r['proname']} must NOT grant EXECUTE to PUBLIC"
        )


# ── 4. /ready reflects worker heartbeat & migrations; /internal/metrics ──────


def test_ready_and_internal_metrics(prod_client: TestClient, owner_engine: Engine) -> None:
    # Clear heartbeat -> /ready must return 503 with worker_heartbeat.ok = False.
    with owner_engine.begin() as conn:
        conn.execute(text("DELETE FROM worker_heartbeat"))

    r_stale = prod_client.get("/ready")
    assert r_stale.status_code == 503
    body_stale = r_stale.json()
    assert body_stale["ready"] is False
    assert body_stale["checks"]["db"]["ok"] is True
    assert body_stale["checks"]["migrations"]["ok"] is True
    assert body_stale["checks"]["worker_heartbeat"]["ok"] is False

    # Record fresh heartbeat -> /ready returns 200!
    record_worker_heartbeat(owner_engine, "test-worker-1")
    r_ok = prod_client.get("/ready")
    assert r_ok.status_code == 200
    assert r_ok.json()["ready"] is True

    # /internal/metrics rejects missing/wrong token and returns queue + latency on valid token.
    assert prod_client.get("/internal/metrics").status_code == 401
    r_m = prod_client.get(
        "/internal/metrics",
        headers={"X-Metrics-Token": "test-metrics-secret-123456"},
    )
    assert r_m.status_code == 200
    m = r_m.json()
    assert "requests_total" in m
    assert "latency_ms" in m
    assert "queue" in m
    assert "dead_letter_count" in m


# ── 5. Uninstall flow, grace-period purge & cross-tenant safety ──────────────


def test_uninstall_and_purge_is_cross_tenant_safe(
    prod_client: TestClient, app_engine: Engine, owner_engine: Engine
) -> None:
    # Provision Tenant A (with Jira + Confluence installations) and Tenant B (bystander).
    cloud_a = f"cloud-purge-a-{uuid4().hex[:10]}"
    jira_a = f"ari:cloud:ecosystem::installation/pa-jira-{uuid4().hex[:8]}"
    conf_a = f"ari:cloud:ecosystem::installation/pa-conf-{uuid4().hex[:8]}"

    cloud_b, jira_b = unique_tenant_claims("purge-b")

    tid_a = provision_tenant(
        app_engine,
        cloud_id=cloud_a,
        installation_id=jira_a,
        site_url="https://site-a.atlassian.net",
        environment="DEVELOPMENT",
        product="jira",
    )
    provision_tenant(
        app_engine,
        cloud_id=cloud_a,
        installation_id=conf_a,
        site_url="https://site-a.atlassian.net",
        environment="DEVELOPMENT",
        product="confluence",
    )
    tid_b = provision_tenant(
        app_engine,
        cloud_id=cloud_b,
        installation_id=jira_b,
        site_url="https://site-b.atlassian.net",
        environment="DEVELOPMENT",
        product="jira",
    )

    # Seed data + audit events in BOTH Tenant A and Tenant B.
    writer = AuditWriter()
    for tid, key in ((tid_a, "KAN-A1"), (tid_b, "KAN-B1")):
        with tenant_transaction(app_engine, tid) as conn:
            chg_id = conn.execute(
                text(
                    "INSERT INTO change (tenant_id, source_type, source_external_id, title) "
                    "VALUES (:t, 'jira_issue', :k, 'Secret customer title') RETURNING id"
                ),
                {"t": tid, "k": key},
            ).scalar_one()
            writer.record(
                conn,
                tenant_id=tid,
                actor_type="user",
                actor_id="557058:u",
                action="change.created",
                target_type="change",
                target_id=str(chg_id),
                outcome="success",
            )

    # 1. Pre-uninstall Confluence on Tenant A -> tenant remains active!
    conf_fit_a = make_fit_token(cloud_id=cloud_a, installation_id=conf_a, principal=None)
    r1 = prod_client.post(
        "/v1/lifecycle/pre-uninstall",
        headers={"Authorization": f"Bearer {conf_fit_a}"},
    )
    assert r1.status_code == 202, r1.text
    assert r1.json()["tenant_status"] == "active"

    # 2. Pre-uninstall Jira (last active installation) -> pending_deletion + purge job queued!
    jira_fit_a = make_fit_token(cloud_id=cloud_a, installation_id=jira_a, principal=None)
    r2 = prod_client.post(
        "/v1/lifecycle/pre-uninstall",
        headers={"Authorization": f"Bearer {jira_fit_a}"},
    )
    assert r2.status_code == 202, r2.text
    assert r2.json()["tenant_status"] == "pending_deletion"
    assert r2.json()["deletion_scheduled_for"] is not None

    # 3. Worker executes scheduled purge job (grace_period_days=0 in test fixture).
    while process_one_job(app_engine, "purge-test-worker"):
        pass

    # Tenant A data (changes + audit_events) is GONE; non-personal deletion record exists.
    with owner_engine.connect() as conn:
        assert (
            conn.execute(
                text("SELECT COUNT(*) FROM change WHERE tenant_id = :t"), {"t": tid_a}
            ).scalar_one()
            == 0
        )
        assert (
            conn.execute(
                text("SELECT COUNT(*) FROM audit_event WHERE tenant_id = :t"), {"t": tid_a}
            ).scalar_one()
            == 0
        )
        del_rec = (
            conn.execute(
                text(
                    "SELECT status, cloud_id_hash FROM tenant_deletion_record WHERE tenant_id = :t"
                ),
                {"t": tid_a},
            )
            .mappings()
            .first()
        )
        assert del_rec is not None
        assert del_rec["status"] == "completed"
        assert cloud_a not in del_rec["cloud_id_hash"]  # hashed, never raw

    # Tenant B is 100% UNTOUCHED and its audit chain still verifies!
    with tenant_transaction(app_engine, tid_b) as conn:
        assert conn.execute(text("SELECT COUNT(*) FROM change")).scalar_one() == 1
        assert verify_chain(conn, tid_b).ok is True


# ── 6. Admin endpoint authorization & immediate delete-my-data ───────────────


def test_admin_endpoints_reject_agents_and_require_site_confirmation(
    prod_client: TestClient, app_engine: Engine
) -> None:
    cloud_id, inst_id = unique_tenant_claims("admin-del")
    fit = make_fit_token(
        cloud_id=cloud_id,
        installation_id=inst_id,
        site_url="https://acme-corp.atlassian.net",
    )
    headers = {"Authorization": f"Bearer {fit}"}

    # Overview works for human principal.
    r_ov = prod_client.get("/v1/admin/overview", headers=headers)
    assert r_ov.status_code == 200, r_ov.text
    ov = r_ov.json()
    assert ov["tenant"]["expected_confirm_site"] == "acme-corp.atlassian.net"
    assert "changes" in ov["stored_data_counts"]

    # Agent token is rejected on admin endpoints.
    raw_agent_tok, _ = generate_execution_token()
    for method, path in (
        ("GET", "/v1/admin/overview"),
        ("POST", "/v1/admin/delete-my-data"),
        ("POST", "/v1/admin/sample-data"),
    ):
        r_ag = prod_client.request(
            method,
            path,
            headers={"Authorization": f"Bearer {raw_agent_tok}", "Idempotency-Key": "k-ag"},
            json={"confirm_site": "acme-corp.atlassian.net", "confirm_phrase": "DELETE MY DATA"},
        )
        assert r_ag.status_code == 401

    # Wrong site confirmation is rejected.
    r_bad = prod_client.post(
        "/v1/admin/delete-my-data",
        headers={**headers, "Idempotency-Key": f"del-bad-{uuid4().hex}"},
        json={"confirm_site": "wrong-site.atlassian.net", "confirm_phrase": "DELETE MY DATA"},
    )
    assert r_bad.status_code == 422
    assert r_bad.json()["error"]["code"] == "validation_error"

    # Exact site + phrase deletes immediately.
    r_ok = prod_client.post(
        "/v1/admin/delete-my-data",
        headers={**headers, "Idempotency-Key": f"del-ok-{uuid4().hex}"},
        json={"confirm_site": "acme-corp.atlassian.net", "confirm_phrase": "DELETE MY DATA"},
    )
    assert r_ok.status_code == 200, r_ok.text
    assert r_ok.json()["status"] == "completed"


# ── 7. Sample-data load & removal idempotence ────────────────────────────────


def test_sample_data_load_and_remove_are_idempotent(prod_client: TestClient) -> None:
    cloud_id, inst_id = unique_tenant_claims("sample")
    fit = make_fit_token(cloud_id=cloud_id, installation_id=inst_id)
    headers = {"Authorization": f"Bearer {fit}"}

    k_load = f"sample-load-{uuid4().hex}"
    r1 = prod_client.post("/v1/admin/sample-data", headers={**headers, "Idempotency-Key": k_load})
    r2 = prod_client.post("/v1/admin/sample-data", headers={**headers, "Idempotency-Key": k_load})
    assert r1.status_code == 200
    assert r2.status_code == 200
    assert r1.json() == r2.json()
    assert r1.json()["label"] == "[SAMPLE]"

    ov_loaded = prod_client.get("/v1/admin/overview", headers=headers).json()
    assert ov_loaded["sample_data_loaded"] is True

    k_rm = f"sample-rm-{uuid4().hex}"
    d1 = prod_client.delete("/v1/admin/sample-data", headers={**headers, "Idempotency-Key": k_rm})
    d2 = prod_client.delete(
        "/v1/admin/sample-data",
        headers={**headers, "Idempotency-Key": f"sample-rm-2-{uuid4().hex}"},
    )
    assert d1.status_code == 200
    assert d2.status_code == 200
    assert d2.json()["changes_removed"] == 0

    ov_clean = prod_client.get("/v1/admin/overview", headers=headers).json()
    assert ov_clean["sample_data_loaded"] is False


# ── 8. prod-check passes on compose.prod.yaml and fails on insecure config ───


def test_prod_check_passes_real_compose_and_fails_insecure(
    tmp_path: Path, app_engine: Engine
) -> None:
    # Real compose.prod.yaml passes.
    assert check_compose_prod(REPO_ROOT / "compose.prod.yaml") == []

    # Deliberately insecure compose file (exposes db port + uses cloudflared) fails.
    bad_compose = tmp_path / "compose.bad.yaml"
    bad_compose.write_text(
        """
services:
  db:
    image: pgvector/pgvector:pg16
    ports:
      - "5432:5432"
  tunnel:
    image: cloudflare/cloudflared:latest
""",
        encoding="utf-8",
    )
    errs = check_compose_prod(bad_compose)
    assert any("publishes host ports" in e for e in errs)
    assert any("cloudflared" in e for e in errs)

    # Deliberately insecure settings fail prod_check.
    bad_settings_errs = check_settings_prod(
        _make_valid_prod_settings(public_base_url="https://abc.trycloudflare.com")
    )
    assert bad_settings_errs

    # Database checks pass on odin_test (allowing test-only maint role).
    assert check_database_prod(TEST_DATABASE_URL, allow_maint_role=True) == []
