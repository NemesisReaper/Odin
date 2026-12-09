#!/usr/bin/env python3
"""Deterministic Decision Drift & Release Readiness demo on the KAN-1 Change.

Demonstrates:
  1. Seeds a Go decision ("Roll out token refresh [SEEDED]") on KAN-1 with 4 conditions:
     - jira_issue_status: KAN-2 in [Done]
     - source_version_unchanged: linked Confluence page "Auth Service Architecture"
     - test_result_pass
     - evidence_fresh (24h)
  2. Initial evaluation -> `valid`.
  3. Drift (a): Confluence page version changes (1 -> 2) via the exact event path
     (`ingest_forge_event` + `process_one_job`) -> condition `violated` -> decision flips
     `valid -> invalid` with the exact structured explanation and an open reassessment task.
  4. Drift (b): Re-evaluate after KAN-2 goes stale -> `jira_issue_status` becomes `unknown`
     -> decision flips `valid -> potentially_stale`.
  5. Seeds one Release (`v1.0.0-token-refresh [SEEDED]`) with an irreversible SQL migration
     (`DROP TABLE legacy_refresh_tokens;`) -> readiness shows `ready=False` with a concrete
     rollback blocker (dimensions kept separate, never collapsed into one score).
  6. Finishes with `verify_chain` -> `ok=True`.

Idempotent and resettable (`make demo-drift-reset`). Clearly labels seeded records.
"""

import argparse
import json
import os
import sys
from datetime import UTC, datetime
from uuid import UUID, uuid4

from odin_evidence.audit import AuditWriter, verify_chain
from sqlalchemy import Engine, create_engine, text

from services.api.auth import ForgeContext
from services.api.db import tenant_transaction
from services.api.decisions import (
    compute_readiness,
    evaluate_decision,
    get_decision_detail,
    record_observation,
    reevaluate_decisions_for_source,
    run_rollback_analysis,
)
from services.api.sync_service import ingest_forge_event
from services.api.worker import mark_source_stale, process_one_job

DEFAULT_CLOUD_ID = "28367dde-5b10-4ac7-9898-7177f80e8ef3"
DEFAULT_ENVIRONMENT = "DEVELOPMENT"
SEED_TAG = "[SEEDED]"
DEMO_PAGE_ID = "demo-auth-arch-page"
_audit = AuditWriter()


def _app_engine() -> Engine:
    url = os.environ.get(
        "TEST_DATABASE_URL",
        "postgresql+psycopg://odin_app:change-me-locally@localhost:5432/odin",
    )
    return create_engine(url, pool_pre_ping=True)


def _owner_engine() -> Engine:
    url = os.environ.get(
        "TEST_MIGRATION_DATABASE_URL",
        "postgresql+psycopg://odin:change-me-locally@localhost:5432/odin",
    )
    return create_engine(url, pool_pre_ping=True)


def _resolve_site_tenant(owner_eng: Engine, *, cloud_id: str, environment: str) -> UUID:
    with owner_eng.connect() as conn:
        tid = conn.execute(
            text("SELECT id FROM tenant WHERE cloud_id = :c AND environment = :e"),
            {"c": cloud_id, "e": environment},
        ).scalar_one_or_none()
    if tid is None:
        raise RuntimeError(
            f"No tenant found for cloud_id={cloud_id!r}, environment={environment!r}. "
            "Open KAN-1 in Jira first to provision the site tenant, or pass --cloud-id."
        )
    return UUID(str(tid))


def _find_kan1(owner_eng: Engine, *, cloud_id: str, environment: str) -> tuple[UUID, UUID, str]:
    tid = _resolve_site_tenant(owner_eng, cloud_id=cloud_id, environment=environment)
    with owner_eng.connect() as conn:
        cid = conn.execute(
            text(
                "SELECT id FROM change "
                "WHERE tenant_id = :t AND source_external_id = 'KAN-1' "
                "LIMIT 1"
            ),
            {"t": tid},
        ).scalar_one_or_none()
        if cid is None:
            raise RuntimeError(
                f"No KAN-1 Change found for tenant {tid} (cloud_id={cloud_id!r}, "
                f"environment={environment!r}). Open the KAN-1 panel in Jira first."
            )
        page = conn.execute(
            text(
                "SELECT e.source_external_id FROM evidence e "
                "JOIN change_evidence ce ON ce.evidence_id = e.id "
                "WHERE ce.tenant_id = :t AND ce.change_id = :c "
                "AND e.source_type = 'confluence_page' "
                "AND e.valid_until IS NULL LIMIT 1"
            ),
            {"t": tid, "c": cid},
        ).scalar_one_or_none()
        return tid, UUID(str(cid)), str(page or DEMO_PAGE_ID)


def reset_demo(*, cloud_id: str, environment: str) -> None:
    owner_eng = _owner_engine()
    tenant_id = _resolve_site_tenant(owner_eng, cloud_id=cloud_id, environment=environment)
    with owner_eng.begin() as conn:
        # Temporarily disable immutability triggers ONLY for cleaning up [SEEDED] demo rows.
        for tbl in (
            "condition_evaluation",
            "decision_validity",
            "decision_condition",
            "decision",
            "readiness_assessment",
            "source_observation",
        ):
            conn.execute(text(f"ALTER TABLE {tbl} DISABLE TRIGGER ALL"))

        dec_ids = [
            r[0]
            for r in conn.execute(
                text("SELECT id FROM decision WHERE tenant_id = :t AND rationale LIKE :pat"),
                {"t": tenant_id, "pat": f"%{SEED_TAG}%"},
            ).all()
        ]
        if dec_ids:
            conn.execute(
                text(
                    "DELETE FROM reassessment_task WHERE tenant_id = :t AND decision_id = ANY(:ids)"
                ),
                {"t": tenant_id, "ids": dec_ids},
            )
            conn.execute(
                text(
                    "DELETE FROM condition_evaluation "
                    "WHERE tenant_id = :t AND decision_id = ANY(:ids)"
                ),
                {"t": tenant_id, "ids": dec_ids},
            )
            conn.execute(
                text(
                    "DELETE FROM decision_validity WHERE tenant_id = :t AND decision_id = ANY(:ids)"
                ),
                {"t": tenant_id, "ids": dec_ids},
            )
            conn.execute(
                text(
                    "DELETE FROM decision_condition "
                    "WHERE tenant_id = :t AND decision_id = ANY(:ids)"
                ),
                {"t": tenant_id, "ids": dec_ids},
            )
            conn.execute(
                text("DELETE FROM decision WHERE tenant_id = :t AND id = ANY(:ids)"),
                {"t": tenant_id, "ids": dec_ids},
            )

        rel_ids = [
            r[0]
            for r in conn.execute(
                text("SELECT id FROM release WHERE tenant_id = :t AND version_label LIKE :pat"),
                {"t": tenant_id, "pat": f"%{SEED_TAG}%"},
            ).all()
        ]
        if rel_ids:
            conn.execute(
                text(
                    "DELETE FROM approval_request WHERE tenant_id = :t AND release_id = ANY(:ids)"
                ),
                {"t": tenant_id, "ids": rel_ids},
            )
            conn.execute(
                text(
                    "DELETE FROM readiness_assessment "
                    "WHERE tenant_id = :t AND release_id = ANY(:ids)"
                ),
                {"t": tenant_id, "ids": rel_ids},
            )
            conn.execute(
                text(
                    "DELETE FROM release_condition WHERE tenant_id = :t AND release_id = ANY(:ids)"
                ),
                {"t": tenant_id, "ids": rel_ids},
            )
            conn.execute(
                text("DELETE FROM release WHERE tenant_id = :t AND id = ANY(:ids)"),
                {"t": tenant_id, "ids": rel_ids},
            )

        ev_ids = [
            r[0]
            for r in conn.execute(
                text("SELECT id FROM evidence WHERE tenant_id = :t AND excerpt LIKE :pat"),
                {"t": tenant_id, "pat": f"%{SEED_TAG}%"},
            ).all()
        ]
        if ev_ids:
            conn.execute(
                text(
                    "DELETE FROM change_evidence WHERE tenant_id = :t AND evidence_id = ANY(:ids)"
                ),
                {"t": tenant_id, "ids": ev_ids},
            )
            conn.execute(
                text("DELETE FROM evidence WHERE tenant_id = :t AND id = ANY(:ids)"),
                {"t": tenant_id, "ids": ev_ids},
            )

        conn.execute(
            text(
                "DELETE FROM source_observation WHERE tenant_id = :t AND recorded_by = 'demo-drift'"
            ),
            {"t": tenant_id},
        )
        conn.execute(
            text(
                "DELETE FROM event_inbox "
                "WHERE tenant_id = :t AND dedupe_key LIKE 'event:demo-drift-%'"
            ),
            {"t": tenant_id},
        )

        for tbl in (
            "condition_evaluation",
            "decision_validity",
            "decision_condition",
            "decision",
            "readiness_assessment",
            "source_observation",
        ):
            conn.execute(text(f"ALTER TABLE {tbl} ENABLE TRIGGER ALL"))

    print(
        f"demo-drift-reset: removed seeded drift decisions, releases, observations, and evidence "
        f"for tenant {tenant_id}."
    )


def _seed_decision(
    conn, *, tenant_id: UUID, change_id: UUID, page_id: str, label: str, version: int
) -> UUID:
    now = datetime.now(UTC)
    dec_id = conn.execute(
        text(
            """
            INSERT INTO decision (
                tenant_id, change_id, version, verdict, rationale,
                decided_by, decided_at, valid_from, status
            ) VALUES (
                :t, :chg, :ver, 'go', :rat, 'demo-human', :now, :now, 'current'
            ) RETURNING id
            """
        ),
        {
            "t": tenant_id,
            "chg": change_id,
            "ver": version,
            "rat": f"Roll out token refresh — {label} {SEED_TAG}",
            "now": now,
        },
    ).scalar_one()

    conds = [
        (
            "kan2_done",
            "jira_issue_status",
            {"issue_key": "KAN-2", "allowed_statuses": ["Done"]},
            {},
        ),
        (
            "auth_arch_unchanged",
            "source_version_unchanged",
            {"source_type": "confluence_page", "source_external_id": page_id},
            {"source_version": "1", "content_hash": "sha256:auth-arch-v1"},
        ),
        ("tests_pass", "test_result_pass", {}, {}),
        ("evidence_fresh_24h", "evidence_fresh", {"max_age_hours": 24}, {}),
    ]
    for key, ctype, params, baseline in conds:
        conn.execute(
            text(
                "INSERT INTO decision_condition "
                "(tenant_id, decision_id, key, type, params, required, baseline) "
                "VALUES (:t, :did, :k, :ct, CAST(:p AS jsonb), true, CAST(:b AS jsonb))"
            ),
            {
                "t": tenant_id,
                "did": dec_id,
                "k": key,
                "ct": ctype,
                "p": json.dumps(params),
                "b": json.dumps(baseline),
            },
        )
    return UUID(str(dec_id))


def run_demo(*, cloud_id: str, environment: str) -> int:
    app_eng = _app_engine()
    owner_eng = _owner_engine()

    tenant_id, change_id, page_id = _find_kan1(
        owner_eng, cloud_id=cloud_id, environment=environment
    )
    reset_demo(cloud_id=cloud_id, environment=environment)
    now = datetime.now(UTC)
    print("\n=== ContextGuard (odin) Decision Drift & Release Readiness Demo ===")
    print(
        f"Tenant: {tenant_id} (cloud_id={cloud_id}, env={environment}) | "
        f"Change: {change_id} (KAN-1) | Confluence page: {page_id}\n"
    )

    # 1. Seed fresh passing observations & Evidence + Go decision v1.
    with tenant_transaction(app_eng, tenant_id) as conn:
        # Refresh existing active evidence freshness on this Change so demo starts `valid`.
        conn.execute(
            text(
                "UPDATE evidence SET sync_status = 'fresh', last_verified_at = :now, "
                "observed_at = :now, stale_reason = NULL, stale_since = NULL "
                "WHERE id IN (SELECT evidence_id FROM change_evidence WHERE change_id = :c) "
                "AND valid_until IS NULL"
            ),
            {"c": change_id, "now": now},
        )
        test_ev_id = conn.execute(
            text(
                """
                INSERT INTO evidence (
                    tenant_id, source_type, source_external_id, source_version,
                    content_hash, excerpt, observed_at, valid_from, evidence_type,
                    confidence, provenance, access_scope, last_verified_at, sync_status
                ) VALUES (
                    :t, 'ci_run', 'run-42', '42', 'sha256:tests-pass',
                    :ex, :now, :now, 'test_result', 1.0,
                    '{"passed": true, "status": "pass"}'::jsonb, 'tenant', :now, 'fresh'
                ) RETURNING id
                """
            ),
            {"t": tenant_id, "ex": f"All 62 tests passed {SEED_TAG}", "now": now},
        ).scalar_one()
        conn.execute(
            text(
                "INSERT INTO change_evidence (tenant_id, change_id, evidence_id) "
                "VALUES (:t, :c, :e)"
            ),
            {"t": tenant_id, "c": change_id, "e": test_ev_id},
        )
        kan2_ev_id = conn.execute(
            text(
                """
                INSERT INTO evidence (
                    tenant_id, source_type, source_external_id, source_version,
                    content_hash, excerpt, observed_at, valid_from, evidence_type,
                    confidence, provenance, access_scope, last_verified_at, sync_status
                ) VALUES (
                    :t, 'jira_issue', 'KAN-2', '2026-12-10T00:00:00Z', 'sha256:kan2',
                    :ex, :now, :now, 'direct_observation', 1.0,
                    '{"status": "Done"}'::jsonb, 'tenant', :now, 'fresh'
                ) RETURNING id
                """
            ),
            {"t": tenant_id, "ex": f"KAN-2 status Done {SEED_TAG}", "now": now},
        ).scalar_one()
        conn.execute(
            text(
                "INSERT INTO change_evidence (tenant_id, change_id, evidence_id) "
                "VALUES (:t, :c, :e)"
            ),
            {"t": tenant_id, "c": change_id, "e": kan2_ev_id},
        )

        record_observation(
            conn,
            tenant_id=tenant_id,
            source_type="jira_issue",
            source_external_id="KAN-2",
            obs_key="jira_status",
            observed_value={"status": "Done"},
            source_origin="refresh",
            source_version="2026-12-10T00:00:00Z",
            evidence_ids=[UUID(str(kan2_ev_id))],
            observed_at=now,
            recorded_by="demo-drift",
        )
        record_observation(
            conn,
            tenant_id=tenant_id,
            source_type="confluence_page",
            source_external_id=page_id,
            obs_key="source_version",
            observed_value={"source_version": "1", "content_hash": "sha256:auth-arch-v1"},
            source_origin="refresh",
            source_version="1",
            observed_at=now,
            recorded_by="demo-drift",
        )

        max_ver = conn.execute(
            text("SELECT COALESCE(MAX(version), 0) FROM decision WHERE change_id = :c"),
            {"c": change_id},
        ).scalar_one()
        dec1_id = _seed_decision(
            conn,
            tenant_id=tenant_id,
            change_id=change_id,
            page_id=page_id,
            label="Scenario A",
            version=int(max_ver) + 1,
        )
        r_init = evaluate_decision(
            conn, tenant_id=tenant_id, decision_id=dec1_id, trigger_source="manual"
        )
        print(f"[1] Initial Go decision ({dec1_id}) -> validity={r_init['validity']}")

    # 2. Drift (a): Confluence page version changes (1 -> 2) via event inbox + worker!
    fake_ctx = ForgeContext(
        tenant_id=tenant_id,
        app_id="ari:cloud:ecosystem::app/b83d664b-4008-4822-ad67-b1c690ba1fec",
        installation_id="ari:cloud:ecosystem::installation/demo",
        environment_type=environment,
        environment_id=None,
        app_version="4.2.0",
        module_type="trigger",
        module_key="odin-confluence-events",
        cloud_id=cloud_id,
        workspace_id=None,
        site_url="https://odin-labs.atlassian.net",
        principal=None,
        claims={},
    )
    with tenant_transaction(app_eng, tenant_id) as conn:
        ingest_forge_event(
            conn,
            ctx=fake_ctx,
            body={
                "eventId": f"demo-drift-{uuid4().hex}",
                "eventType": "avi:confluence:updated:page",
                "eventCreatedDate": datetime.now(UTC).isoformat(),
                "content": {"id": page_id, "version": {"number": 2}},
            },
        )
    while process_one_job(app_eng, "demo-worker"):
        pass

    with tenant_transaction(app_eng, tenant_id) as conn:
        d1 = get_decision_detail(conn, dec1_id)
        print(
            f"[2] Drift (a) Confluence page version 1 -> 2 => "
            f"validity={d1['validity']} (verdict unchanged: {d1['verdict']})"
        )
        for ex in d1["explanation"]:
            print(
                f"    Explanation: {ex['condition']}: {ex['from']} -> {ex['to']} ({ex['reason']})"
            )

    # 3. Drift (b): Supersede with fresh baseline, then KAN-2 goes stale -> potentially_stale!
    with tenant_transaction(app_eng, tenant_id) as conn:
        conn.execute(
            text("UPDATE decision SET status = 'superseded', valid_until = now() WHERE id = :id"),
            {"id": dec1_id},
        )
        fresh_now = datetime.now(UTC)
        conn.execute(
            text(
                "UPDATE evidence SET sync_status = 'fresh', last_verified_at = :now, "
                "observed_at = :now, stale_reason = NULL, stale_since = NULL "
                "WHERE id IN (SELECT evidence_id FROM change_evidence WHERE change_id = :c) "
                "AND valid_until IS NULL"
            ),
            {"c": change_id, "now": fresh_now},
        )
        record_observation(
            conn,
            tenant_id=tenant_id,
            source_type="confluence_page",
            source_external_id=page_id,
            obs_key="source_version",
            observed_value={"source_version": "1", "content_hash": "sha256:auth-arch-v1"},
            source_origin="refresh",
            source_version="1",
            observed_at=fresh_now,
            recorded_by="demo-drift",
        )
        max_ver2 = conn.execute(
            text("SELECT COALESCE(MAX(version), 0) FROM decision WHERE change_id = :c"),
            {"c": change_id},
        ).scalar_one()
        dec2_id = _seed_decision(
            conn,
            tenant_id=tenant_id,
            change_id=change_id,
            page_id=page_id,
            label="Scenario B",
            version=int(max_ver2) + 1,
        )
        r2_init = evaluate_decision(
            conn, tenant_id=tenant_id, decision_id=dec2_id, trigger_source="manual"
        )
        print(f"[3] Fresh Go decision ({dec2_id}) -> validity={r2_init['validity']}")

        mark_source_stale(
            conn,
            tenant_id=tenant_id,
            source_type="jira_issue",
            source_external_id="KAN-2",
            event_type="avi:jira:updated:issue",
        )
        reevaluate_decisions_for_source(
            conn,
            tenant_id=tenant_id,
            source_type="jira_issue",
            source_external_id="KAN-2",
            trigger_source="event",
        )
        d2 = get_decision_detail(conn, dec2_id)
        print(
            f"[4] Drift (b) KAN-2 evidence marked stale => "
            f"validity={d2['validity']} (verdict unchanged: {d2['verdict']})"
        )
        for ex in d2["explanation"]:
            print(
                f"    Explanation: {ex['condition']}: {ex['from']} -> {ex['to']} ({ex['reason']})"
            )

    # 4. Seed Release with irreversible SQL migration -> readiness shows blocker.
    with tenant_transaction(app_eng, tenant_id) as conn:
        rel_id = conn.execute(
            text(
                "INSERT INTO release (tenant_id, change_id, version_label, status, created_by) "
                "VALUES (:t, :c, :ver, 'draft', 'demo-human') RETURNING id"
            ),
            {"t": tenant_id, "c": change_id, "ver": f"v1.0.0-token-refresh {SEED_TAG}"},
        ).scalar_one()
        run_rollback_analysis(
            conn,
            tenant_id=tenant_id,
            release_id=UUID(str(rel_id)),
            sql_text=(
                "ALTER TABLE token_cache ADD COLUMN note text; DROP TABLE legacy_refresh_tokens;"
            ),
            items=None,
            actor_type="user",
            actor_id="demo-human",
        )
        readiness = compute_readiness(conn, tenant_id=tenant_id, release_id=UUID(str(rel_id)))
        print(
            f"[5] Release readiness ({readiness['version_label']}): "
            f"ready={readiness['dimensions']['ready']}, "
            f"blockers={readiness['dimensions']['blocker_count']}, "
            f"unknowns={readiness['dimensions']['unknown_count']}, "
            f"rollback={readiness['rollback']['classification']}"
        )

    # 5. Verify tenant audit chain.
    with tenant_transaction(app_eng, tenant_id) as conn:
        verify = verify_chain(conn, tenant_id)
    print(
        f"[6] Audit chain verify -> ok={verify.ok}, checked_events={verify.checked_events}, "
        f"broken_seq={verify.broken_seq}\n"
    )
    return 0 if verify.ok else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="ContextGuard decision drift demo")
    parser.add_argument("--reset", action="store_true")
    parser.add_argument(
        "--cloud-id",
        default=os.environ.get("ODIN_TARGET_CLOUD_ID", DEFAULT_CLOUD_ID),
        help="Target Atlassian site cloud_id (default: ODIN_TARGET_CLOUD_ID or odin-labs)",
    )
    parser.add_argument(
        "--environment",
        default=os.environ.get("ODIN_TARGET_ENVIRONMENT", DEFAULT_ENVIRONMENT),
        help="Target Forge environment (default: DEVELOPMENT)",
    )
    args = parser.parse_args()
    try:
        if args.reset:
            reset_demo(cloud_id=args.cloud_id, environment=args.environment)
            return 0
        return run_demo(cloud_id=args.cloud_id, environment=args.environment)
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
