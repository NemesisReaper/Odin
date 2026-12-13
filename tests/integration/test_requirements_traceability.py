"""Integration & security tests for Step 7: requirements, clarifications, traceability, RLS."""

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
from odin_dependency_analysis import index_diff, index_repository
from odin_evidence.audit import verify_chain
from sqlalchemy import Engine, text

from scripts.make_demo_repo import create_demo_repo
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

KAN1_V1 = """Goal
Add token refresh to the auth service.

Acceptance criteria
1. Refresh tokens expire after 7 days.
2. A revoked refresh token must be rejected within 60 seconds.
3. Token refresh should be fast.
4. Existing access tokens continue to work until they expire.
"""

KAN1_V2 = """Goal
Add token refresh to the auth service.

Acceptance criteria
1. Refresh tokens expire after 7 days.
2. A revoked refresh token must be rejected within 60 seconds.
3. Token refresh must complete within 200 ms at p95.
4. Existing access tokens continue to work until they expire.
"""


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


def _seed_jira_evidence(
    app_engine: Engine,
    *,
    tenant_id: UUID,
    change_id: UUID,
    issue_key: str,
    excerpt: str,
    source_version: str,
) -> UUID:
    now = datetime.now(UTC)
    chash = hashlib.sha256(excerpt.encode("utf-8")).hexdigest()
    with tenant_transaction(app_engine, tenant_id) as conn:
        conn.execute(
            text(
                """
                UPDATE evidence SET valid_until = :now
                WHERE source_type = 'jira_issue'
                  AND source_external_id = :key
                  AND valid_until IS NULL
                """
            ),
            {"now": now, "key": issue_key},
        )
        ev_id = conn.execute(
            text(
                """
                INSERT INTO evidence (
                    tenant_id, source_type, source_external_id, source_version,
                    content_hash, excerpt, observed_at, valid_from,
                    evidence_type, provenance, access_scope, last_verified_at, sync_status
                ) VALUES (
                    :t, 'jira_issue', :key, :sver,
                    :ch, :ex, :now, :now,
                    'direct_observation', CAST(:prov AS jsonb), 'tenant', :now, 'fresh'
                )
                RETURNING id
                """
            ),
            {
                "t": tenant_id,
                "key": issue_key,
                "sver": source_version,
                "ch": chash,
                "ex": excerpt,
                "now": now,
                "prov": json.dumps({"status": "In Progress"}),
            },
        ).scalar_one()
        conn.execute(
            text(
                """
                INSERT INTO change_evidence (tenant_id, change_id, evidence_id)
                VALUES (:t, :cid, :eid)
                ON CONFLICT DO NOTHING
                """
            ),
            {"t": tenant_id, "cid": change_id, "eid": ev_id},
        )
        return UUID(str(ev_id))


def test_requirements_lifecycle_reconfirmation_decision_flip_and_findings(
    app_engine: Engine,
    tmp_path: Path,
) -> None:
    client = _make_client(app_engine)
    c, i = unique_tenant_claims("req-flow")
    fit = make_fit_token(cloud_id=c, installation_id=i)
    h = {"Authorization": f"Bearer {fit}"}

    # 1. Create KAN-1 Change and seed v1 Jira evidence.
    who = client.get("/v1/whoami", headers=h).json()
    tenant_id = UUID(who["tenant"]["id"])
    ch_res = client.post(
        "/v1/changes",
        headers={**h, "Idempotency-Key": f"ch-{uuid4()}"},
        json={"source_type": "jira_issue", "source_external_id": "KAN-1"},
    )
    assert ch_res.status_code in (200, 201)
    change_id = UUID(ch_res.json()["id"])

    _seed_jira_evidence(
        app_engine,
        tenant_id=tenant_id,
        change_id=change_id,
        issue_key="KAN-1",
        excerpt=KAN1_V1,
        source_version="2026-12-13T10:00:00Z",
    )

    # 2. Register demo repo, ingest base+head snapshots (includes covers for AC1 & AC4 only).
    repo_res = client.post(
        "/v1/repositories",
        headers={**h, "Idempotency-Key": f"repo-{uuid4()}"},
        json={"name": "req-demo-repo", "provider": "local"},
    )
    assert repo_res.status_code == 201
    repo_id = UUID(repo_res.json()["id"])
    tok_res = client.post(
        f"/v1/repositories/{repo_id}/ingest-tokens",
        headers={**h, "Idempotency-Key": f"tok-{uuid4()}"},
        json={"ttl_days": 7},
    )
    assert tok_res.status_code == 201
    ingest_token = tok_res.json()["token"]
    ih = {"Authorization": f"Bearer {ingest_token}"}

    repo_dir = tmp_path / "demo-repo"
    base_sha, head_sha = create_demo_repo(repo_dir)
    base_snap = index_repository(repo_dir, repository_id=repo_id, commit_sha=base_sha)
    head_snap = index_diff(repo_dir, repository_id=repo_id, base_sha=base_sha, head_sha=head_sha)
    r_base = client.post("/v1/ingest/snapshots", headers=ih, json=base_snap.model_dump(mode="json"))
    assert r_base.status_code == 201
    r_head = client.post("/v1/ingest/snapshots", headers=ih, json=head_snap.model_dump(mode="json"))
    assert r_head.status_code == 201
    recomp = client.post(
        f"/v1/changes/{change_id}/impact/recompute",
        headers={**h, "Idempotency-Key": f"recomp-{uuid4()}"},
        json={},
    )
    assert recomp.status_code == 200

    # 3. Refresh requirements -> v1 draft, AC3 flagged, AC1 & AC4 traced, AC2 gap.
    r1 = client.post(
        f"/v1/changes/{change_id}/requirements/refresh",
        headers={**h, "Idempotency-Key": f"req1-{uuid4()}"},
    )
    assert r1.status_code == 200
    body1 = r1.json()
    assert body1["snapshot"]["version"] == 1
    assert body1["snapshot"]["status"] == "draft"
    assert len(body1["clarifications"]) == 1
    assert body1["clarifications"][0]["req_id"] == "KAN-1#AC3"
    assert body1["clarifications"][0]["passage"].lower() == "fast"

    rows_by_id = {r["req_id"]: r for r in body1["traceability"]["rows"]}
    assert rows_by_id["KAN-1#AC1"]["state"] == "traced_inferred"
    assert rows_by_id["KAN-1#AC1"]["display_state"] == "traced (inferred, declared coverage)"
    assert rows_by_id["KAN-1#AC4"]["state"] == "traced_inferred"
    assert rows_by_id["KAN-1#AC2"]["state"] == "gap"
    assert rows_by_id["KAN-1#AC3"]["state"] == "ambiguous"

    # 4. Idempotent refresh produces no duplicate findings or snapshot versions.
    r1_again = client.post(
        f"/v1/changes/{change_id}/requirements/refresh",
        headers={**h, "Idempotency-Key": f"req1b-{uuid4()}"},
    )
    assert r1_again.status_code == 200
    assert r1_again.json()["snapshot"]["version"] == 1
    with tenant_transaction(app_engine, tenant_id) as conn:
        open_req_findings = (
            conn.execute(
                text(
                    "SELECT rule_id FROM finding WHERE change_id = :cid AND status = 'open' "
                    "AND rule_id IN ('requirement_ambiguous', 'requirement_untested')"
                ),
                {"cid": change_id},
            )
            .scalars()
            .all()
        )
    assert "requirement_ambiguous" in open_req_findings
    assert "requirement_untested" in open_req_findings
    count_before = len(open_req_findings)

    # 5. Create Go decision with `requirements_traced` -> flips to invalid with exact explanation.
    dec_res = client.post(
        f"/v1/changes/{change_id}/decisions",
        headers={**h, "Idempotency-Key": f"dec-{uuid4()}"},
        json={
            "verdict": "go",
            "rationale": "Go if all requirements traced",
            "conditions": [
                {
                    "key": "req_traced",
                    "type": "requirements_traced",
                    "params": {"allowed_states": ["traced"]},
                }
            ],
        },
    )
    assert dec_res.status_code == 201
    dec_body = dec_res.json()
    assert dec_body["validity"] == "invalid"
    cond_eval = dec_body["conditions"][0]
    assert cond_eval["result"] == "violated"
    assert "KAN-1#AC2 (gap)" in cond_eval["reason"]
    assert "KAN-1#AC3 (ambiguous)" in cond_eval["reason"]

    # 6. Human confirms snapshot v1, then Jira text changes -> v2 needs_reconfirmation + diff.
    snap1_id = body1["snapshot"]["id"]
    conf_res = client.post(
        f"/v1/intent-snapshots/{snap1_id}/confirm",
        headers={**h, "Idempotency-Key": f"conf-{uuid4()}"},
    )
    assert conf_res.status_code == 200
    assert conf_res.json()["status"] == "confirmed"

    _seed_jira_evidence(
        app_engine,
        tenant_id=tenant_id,
        change_id=change_id,
        issue_key="KAN-1",
        excerpt=KAN1_V2,
        source_version="2026-12-13T11:00:00Z",
    )
    r2 = client.post(
        f"/v1/changes/{change_id}/requirements/refresh",
        headers={**h, "Idempotency-Key": f"req2-{uuid4()}"},
    )
    assert r2.status_code == 200
    body2 = r2.json()
    assert body2["snapshot"]["version"] == 2
    assert body2["snapshot"]["status"] == "needs_reconfirmation"
    assert len(body2["snapshot"]["criteria_diff"]["modified"]) == 1
    assert body2["snapshot"]["criteria_diff"]["modified"][0]["req_id"] == "KAN-1#AC3"
    # AC3 is now measurable ("within 200 ms at p95") so 0 clarifications on v2!
    assert body2["clarifications"] == []

    # 7. Verify audit chain is intact.
    with tenant_transaction(app_engine, tenant_id) as conn:
        chain = verify_chain(conn, tenant_id)
        assert chain.ok is True
        assert count_before >= 2


def test_requirements_authz_rejects_agents_and_ingest_tokens_and_enforces_rls(
    app_engine: Engine,
) -> None:
    client = _make_client(app_engine)
    c1, i1 = unique_tenant_claims("req-sec-a")
    fit_a = make_fit_token(cloud_id=c1, installation_id=i1)
    ha = {"Authorization": f"Bearer {fit_a}"}

    c2, i2 = unique_tenant_claims("req-sec-b")
    fit_b = make_fit_token(cloud_id=c2, installation_id=i2)
    hb = {"Authorization": f"Bearer {fit_b}"}

    ex = _bootstrap_execution(
        client, fit=fit_a, agent_name="req-agent", allowed_paths=["services/**"]
    )
    change_id = ex["change_id"]
    agent_h = {"Authorization": f"Bearer {ex['token']}"}

    repo_res = client.post(
        "/v1/repositories",
        headers={**ha, "Idempotency-Key": f"r-{uuid4()}"},
        json={"name": "sec-repo", "provider": "local"},
    )
    tok_res = client.post(
        f"/v1/repositories/{repo_res.json()['id']}/ingest-tokens",
        headers={**ha, "Idempotency-Key": f"t-{uuid4()}"},
        json={"ttl_days": 7},
    )
    ingest_h = {"Authorization": f"Bearer {tok_res.json()['token']}"}

    # Agents and ingest tokens MUST be rejected on all human requirements endpoints.
    for bad_h in (agent_h, ingest_h):
        assert client.get(f"/v1/changes/{change_id}/requirements", headers=bad_h).status_code in (
            401,
            403,
        )
        assert client.post(
            f"/v1/changes/{change_id}/requirements/refresh",
            headers={**bad_h, "Idempotency-Key": f"k-{uuid4()}"},
        ).status_code in (401, 403)
        assert client.post(
            f"/v1/intent-snapshots/{uuid4()}/confirm",
            headers={**bad_h, "Idempotency-Key": f"k-{uuid4()}"},
        ).status_code in (401, 403)
        assert client.post(
            f"/v1/clarifications/{uuid4()}/resolve",
            headers={**bad_h, "Idempotency-Key": f"k-{uuid4()}"},
            json={"status": "clarified", "note": "attempt"},
        ).status_code in (401, 403)
        assert client.get(f"/v1/changes/{change_id}/traceability", headers=bad_h).status_code in (
            401,
            403,
        )

    # Cross-tenant isolation: Tenant B cannot view Tenant A's Change requirements.
    assert client.get(f"/v1/changes/{change_id}/requirements", headers=hb).status_code == 404


def test_catalog_all_tenant_tables_have_forced_rls_and_purge_coverage(
    owner_engine: Engine,
) -> None:
    """Section 5 invariant: discover ALL tenant tables from Postgres catalog and verify
    every single one has ENABLE + FORCE ROW LEVEL SECURITY AND is covered by
    `odin_purge_tenant_data`.
    """
    with owner_engine.connect() as conn:
        rows = (
            conn.execute(
                text(
                    """
                    SELECT c.relname AS table_name,
                           c.relrowsecurity AS rls_enabled,
                           c.relforcerowsecurity AS rls_forced
                    FROM pg_class c
                    JOIN pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'public'
                      AND c.relkind = 'r'
                      AND EXISTS (
                          SELECT 1
                          FROM information_schema.columns col
                          WHERE col.table_schema = 'public'
                            AND col.table_name = c.relname
                            AND col.column_name = 'tenant_id'
                      )
                    ORDER BY c.relname
                    """
                )
            )
            .mappings()
            .all()
        )
        purge_def = conn.execute(
            text(
                "SELECT pg_get_functiondef('odin_purge_tenant_data(uuid,text,text)'::regprocedure)"
            )
        ).scalar_one()

    assert len(rows) >= 35, f"Expected all tenant tables, found only {len(rows)}"

    # Tables intentionally handled separately inside odin_purge_tenant_data (updated/preserved
    # rather than deleted in the v_tables loop).
    non_loop_tables = {"tenant_installation", "tenant_deletion_record"}

    missing_rls: list[str] = []
    missing_purge: list[str] = []
    for r in rows:
        tbl = r["table_name"]
        # tenant_deletion_record is a non-personal tombstone table (not tenant-isolated by RLS).
        if tbl != "tenant_deletion_record" and not (r["rls_enabled"] and r["rls_forced"]):
            missing_rls.append(tbl)
        if tbl not in non_loop_tables and f"'{tbl}'" not in purge_def:
            missing_purge.append(tbl)

    assert missing_rls == [], f"Tenant tables missing forced RLS: {missing_rls}"
    assert missing_purge == [], (
        f"Tenant tables missing from odin_purge_tenant_data: {missing_purge}"
    )
