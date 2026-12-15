#!/usr/bin/env python3
"""Step 10 Demo: Release Prediction, Verified Incident Outcome, Lesson Approval,
Risk Radar, and Seeded Calibration (N=12) on KAN-1.

Strictly targets the real site tenant via `--cloud-id` / `ODIN_TARGET_CLOUD_ID`.
Seeded calibration rows are strictly flagged `is_seeded=true` and excluded from real calibration.
"""

import argparse
import os
from datetime import UTC, datetime, timedelta
from uuid import UUID

from odin_evidence.audit import verify_chain
from sqlalchemy import create_engine, text

from services.api.db import tenant_transaction
from services.api.risk_service import (
    approve_lesson_candidate,
    get_calibration_report,
    record_release_prediction,
    report_release_outcome,
    sync_and_get_risk_radar,
    verify_release_outcome,
)

DEFAULT_CLOUD_ID = "28367dde-5b10-4ac7-9898-7177f80e8ef3"
DEFAULT_ENV = "DEVELOPMENT"
DEFAULT_ISSUE_KEY = "KAN-1"


def _urls() -> tuple[str, str]:
    app_url = os.environ.get(
        "DATABASE_URL",
        "postgresql+psycopg://odin_app:change-me-locally@127.0.0.1:5432/odin",
    )
    owner_url = os.environ.get(
        "OWNER_DATABASE_URL",
        "postgresql+psycopg://odin:change-me-locally@127.0.0.1:5432/odin",
    )
    return app_url, owner_url


def _resolve_target(
    owner_url: str, *, cloud_id: str, environment: str, issue_key: str
) -> tuple[UUID, UUID]:
    eng = create_engine(owner_url, pool_pre_ping=True)
    with eng.connect() as conn:
        t_row = conn.execute(
            text("SELECT id FROM tenant WHERE cloud_id = :c AND environment = :e LIMIT 1"),
            {"c": cloud_id, "e": environment},
        ).first()
        if t_row is None:
            raise SystemExit(f"ERROR: Tenant not found for cloud_id={cloud_id} env={environment}")
        tid = UUID(str(t_row[0]))
        c_row = conn.execute(
            text(
                "SELECT id FROM change WHERE tenant_id = :t AND source_external_id = :k "
                "ORDER BY created_at ASC LIMIT 1"
            ),
            {"t": tid, "k": issue_key},
        ).first()
        if c_row is None:
            raise SystemExit(f"ERROR: Change {issue_key} not found for tenant {tid}")
        return tid, UUID(str(c_row[0]))


def _reset(owner_url: str, *, tenant_id: UUID, change_id: UUID) -> None:
    eng = create_engine(owner_url, pool_pre_ping=True)
    with eng.begin() as conn:
        conn.execute(text("SET LOCAL odin.purge_active = 'on'"))
        rel_ids = [
            r[0]
            for r in conn.execute(
                text(
                    "SELECT id FROM release WHERE tenant_id = :t AND change_id = :c "
                    "AND (version_label LIKE '[SEEDED-OUTCOME]%' "
                    "OR version_label LIKE '[SEEDED-CALIB]%')"
                ),
                {"t": tenant_id, "c": change_id},
            ).all()
        ]
        conn.execute(
            text("DELETE FROM memory_record WHERE tenant_id = :t AND is_seeded = true"),
            {"t": tenant_id},
        )
        conn.execute(
            text("DELETE FROM lesson_candidate WHERE tenant_id = :t AND is_seeded = true"),
            {"t": tenant_id},
        )
        conn.execute(
            text("DELETE FROM risk_item WHERE tenant_id = :t AND is_seeded = true"),
            {"t": tenant_id},
        )
        conn.execute(
            text("DELETE FROM release_outcome WHERE tenant_id = :t AND is_seeded = true"),
            {"t": tenant_id},
        )
        conn.execute(
            text("DELETE FROM release_prediction WHERE tenant_id = :t AND is_seeded = true"),
            {"t": tenant_id},
        )
        if rel_ids:
            conn.execute(
                text("DELETE FROM release_outcome WHERE release_id = ANY(:ids)"),
                {"ids": rel_ids},
            )
            conn.execute(
                text("DELETE FROM release_prediction WHERE release_id = ANY(:ids)"),
                {"ids": rel_ids},
            )
            conn.execute(
                text("DELETE FROM readiness_assessment WHERE release_id = ANY(:ids)"),
                {"ids": rel_ids},
            )
            conn.execute(
                text("DELETE FROM release WHERE id = ANY(:ids)"),
                {"ids": rel_ids},
            )
    print(f"[demo-outcome] Reset complete for tenant={tenant_id} change={change_id}.")


def run_demo(*, cloud_id: str, environment: str, issue_key: str, reset: bool) -> int:
    app_url, owner_url = _urls()
    tenant_id, change_id = _resolve_target(
        owner_url, cloud_id=cloud_id, environment=environment, issue_key=issue_key
    )
    if reset:
        _reset(owner_url, tenant_id=tenant_id, change_id=change_id)
        return 0

    _reset(owner_url, tenant_id=tenant_id, change_id=change_id)
    app_eng = create_engine(app_url, pool_pre_ping=True)
    now = datetime.now(UTC)

    with tenant_transaction(app_eng, tenant_id) as conn:
        # 1. Release prediction -> incident outcome -> different-human verify -> approve lesson.
        rel_id = UUID(
            str(
                conn.execute(
                    text(
                        "INSERT INTO release "
                        "(tenant_id, change_id, version_label, status, created_by, "
                        "rollback_analysis) "
                        "VALUES (:t, :c, '[SEEDED-OUTCOME] v1.0.0-token-refresh', "
                        "'draft', 'demo-user-1', "
                        'CAST(\'{"irreversible_count": 1, "items": ["demo_drop_col"]}\' '
                        "AS jsonb)) RETURNING id"
                    ),
                    {"t": tenant_id, "c": change_id},
                ).scalar_one()
            )
        )
        pred = record_release_prediction(
            conn, tenant_id=tenant_id, release_id=rel_id, change_id=change_id, is_seeded=True
        )
        out = report_release_outcome(
            conn,
            tenant_id=tenant_id,
            release_id=rel_id,
            outcome_type="incident",
            severity="high",
            occurred_at=now + timedelta(seconds=5),
            notes="[SEEDED-OUTCOME] Token refresh latency spike after rollout",
            jira_key=issue_key,
            supersedes_id=None,
            actor_id="demo-user-1",
            actor_type="human",
            is_seeded=True,
        )
        verified = verify_release_outcome(
            conn,
            tenant_id=tenant_id,
            outcome_id=UUID(out["id"]),
            actor_id="demo-reviewer-2",
            actor_type="human",
        )
        cand_id = verified["lesson_candidates_created"][0]["id"]
        approved_mem = approve_lesson_candidate(
            conn,
            tenant_id=tenant_id,
            candidate_id=UUID(cand_id),
            actor_id="demo-reviewer-2",
            actor_type="human",
            component="auth-service",
            rule_id="no-gateway-to-auth-internals",
        )

        # 2. Seed N=12 historical [SEEDED-CALIB] releases/predictions/outcomes for calibration demo.
        for idx in range(12):
            h_rel = UUID(
                str(
                    conn.execute(
                        text(
                            "INSERT INTO release "
                            "(tenant_id, change_id, version_label, status, created_by) "
                            "VALUES (:t, :c, :lbl, 'released', 'demo-calib') RETURNING id"
                        ),
                        {"t": tenant_id, "c": change_id, "lbl": f"[SEEDED-CALIB] hist-{idx + 1}"},
                    ).scalar_one()
                )
            )
            band = "high" if idx < 10 else "low"
            otype = "incident" if idx < 7 else "success"
            pred_ts = now - timedelta(days=30 - idx)
            occ_ts = pred_ts + timedelta(hours=6)
            conn.execute(
                text(
                    "INSERT INTO release_prediction (tenant_id, release_id, change_id, "
                    "policy_version, risk_band, label, is_seeded, created_at) VALUES "
                    "(:t, :r, :c, 'risk-heuristic-v1', :b, "
                    "'rule-based heuristic, not a statistical model', true, :pts)"
                ),
                {"t": tenant_id, "r": h_rel, "c": change_id, "b": band, "pts": pred_ts},
            )
            conn.execute(
                text(
                    "INSERT INTO release_outcome (tenant_id, release_id, change_id, outcome_type, "
                    "severity, occurred_at, notes, source, status, reported_by, verified_by, "
                    "verified_at, is_seeded) VALUES (:t, :r, :c, :ot, 'medium', :ots, "
                    "'[SEEDED-CALIB] historical demo', 'human_reported', 'verified', "
                    "'demo-user-1', 'demo-reviewer-2', :ots, true)"
                ),
                {"t": tenant_id, "r": h_rel, "c": change_id, "ot": otype, "ots": occ_ts},
            )

        radar = sync_and_get_risk_radar(
            conn, tenant_id=tenant_id, change_id=change_id, include_sample=False
        )
        real_calib = get_calibration_report(conn, min_calibration_n=10, include_seeded=False)
        seeded_calib = get_calibration_report(conn, min_calibration_n=10, include_seeded=True)
        chain = verify_chain(conn, tenant_id)

    print("=== ContextGuard (odin) — Step 10 Outcomes, Calibration & Risk Demo ===")
    print(f"Tenant: {tenant_id} | Change: {change_id} ({issue_key})")
    print(
        f"\n[1] Prediction: band={pred['risk_band'].upper()} ({pred['label']}) "
        f"sample={pred['is_sample']} factors={len(pred['contributing_factors'])}"
    )
    print(
        f"[2] Outcome: {out['outcome_type']} ({out['severity']}) -> status=verified "
        f"sample={out['is_sample']}"
    )
    print(
        f"[3] Lesson Approved: [{approved_mem['record_type']}] {approved_mem['title']} "
        f"sample={approved_mem['is_sample']}"
    )
    print(
        f"[4] Risk Radar (real only): open={radar['counts']['open']} "
        f"high_or_critical={radar['counts']['high_or_critical']} | "
        f"sample/demo ({radar['sample_counts']['label']}): "
        f"open={radar['sample_counts']['open']} total={radar['sample_counts']['total']}"
    )
    print(
        f"[5] Real Calibration (seeded excluded): "
        f"total_verified={real_calib['total_verified_pairs']} "
        f"excluded_seeded={real_calib['excluded']['seeded_or_sample']}"
    )
    print(
        f"[6] Seeded Calibration Demo (counts only): "
        f"total_verified={seeded_calib['total_verified_pairs']} "
        f"| label='{seeded_calib['seeded_disclaimer']}'"
    )
    for pol in seeded_calib["policies"]:
        for b in pol["bands"]:
            if b["n"] > 0:
                print(
                    f"    band={b['predicted_band']}: n={b['n']} adverse={b['adverse_count']} "
                    f"clean={b['clean_count']} status='{b['status']}'"
                )
    print(f"\n[7] Audit Chain Verify: ok={chain.ok} checked_events={chain.checked_events}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Step 10 outcomes/calibration/risk demo")
    parser.add_argument(
        "--cloud-id", default=os.environ.get("ODIN_TARGET_CLOUD_ID", DEFAULT_CLOUD_ID)
    )
    parser.add_argument("--environment", default=os.environ.get("ODIN_TARGET_ENV", DEFAULT_ENV))
    parser.add_argument("--issue-key", default=DEFAULT_ISSUE_KEY)
    parser.add_argument("--reset", action="store_true")
    args = parser.parse_args()
    return run_demo(
        cloud_id=args.cloud_id,
        environment=args.environment,
        issue_key=args.issue_key,
        reset=args.reset,
    )


if __name__ == "__main__":
    raise SystemExit(main())
