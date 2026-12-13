#!/usr/bin/env python3
"""Step 7 Demo: Requirements, Ambiguity, Traceability, and Decision Flip on KAN-1.

Strictly targets the real site tenant (by `--cloud-id` / `ODIN_TARGET_CLOUD_ID` + environment).
Labels any seeded decision/repo records `[SEEDED-TRACE]`, is idempotent, and supports `--reset`.
"""

import argparse
import json
import os
import shutil
import tempfile
from pathlib import Path
from uuid import UUID

from odin_dependency_analysis import index_diff, index_repository
from odin_evidence.audit import verify_chain
from sqlalchemy import create_engine, text

from scripts.make_demo_repo import create_demo_repo
from services.api.db import tenant_transaction
from services.api.decisions import evaluate_decision
from services.api.graph_service import (
    compute_and_store_change_impact,
    ingest_snapshot,
)
from services.api.requirements_service import (
    refresh_requirements_for_change,
)

DEFAULT_CLOUD_ID = "28367dde-5b10-4ac7-9898-7177f80e8ef3"
DEFAULT_ENV = "DEVELOPMENT"
DEFAULT_ISSUE_KEY = "KAN-1"
DEMO_REPO_NAME = "[SEEDED-TRACE] auth-demo-repo"
DEMO_RATIONALE = "[SEEDED-TRACE] Go on KAN-1 token refresh provided all requirements are traced"


def _db_urls() -> tuple[str, str]:
    app_url = os.environ.get(
        "DATABASE_URL",
        "postgresql+psycopg://odin_app:change-me-locally@127.0.0.1:5432/odin",
    )
    owner_url = os.environ.get(
        "OWNER_DATABASE_URL",
        "postgresql+psycopg://odin:change-me-locally@127.0.0.1:5432/odin",
    )
    return app_url, owner_url


def _resolve_target_tenant_and_change(
    owner_url: str,
    *,
    cloud_id: str,
    environment: str,
    issue_key: str,
) -> tuple[UUID, UUID]:
    owner_engine = create_engine(owner_url, pool_pre_ping=True)
    with owner_engine.connect() as conn:
        t_row = (
            conn.execute(
                text("SELECT id FROM tenant WHERE cloud_id = :cid AND environment = :env LIMIT 1"),
                {"cid": cloud_id, "env": environment},
            )
            .mappings()
            .first()
        )
        if t_row is None:
            raise SystemExit(
                f"ERROR: Tenant not found for cloud_id={cloud_id} environment={environment}. "
                "Open KAN-1 in Jira first to provision the site tenant."
            )
        tenant_id = UUID(str(t_row["id"]))
        c_row = (
            conn.execute(
                text(
                    "SELECT id FROM change "
                    "WHERE tenant_id = :t AND source_external_id = :key "
                    "ORDER BY created_at ASC LIMIT 1"
                ),
                {"t": tenant_id, "key": issue_key},
            )
            .mappings()
            .first()
        )
        if c_row is None:
            raise SystemExit(
                f"ERROR: Change {issue_key} not found for tenant {tenant_id}. "
                "Open KAN-1 in Jira and click Refresh sources first."
            )
        return tenant_id, UUID(str(c_row["id"]))


def _reset_demo(owner_url: str, *, tenant_id: UUID, change_id: UUID) -> None:
    owner_engine = create_engine(owner_url, pool_pre_ping=True)
    with owner_engine.begin() as conn:
        conn.execute(text("SET LOCAL odin.purge_active = 'on'"))
        # Remove seeded decisions.
        dec_ids = [
            r[0]
            for r in conn.execute(
                text(
                    "SELECT id FROM decision WHERE tenant_id = :t AND change_id = :cid "
                    "AND rationale LIKE '[SEEDED-TRACE]%'"
                ),
                {"t": tenant_id, "cid": change_id},
            ).all()
        ]
        for did in dec_ids:
            conn.execute(text("DELETE FROM reassessment_task WHERE decision_id = :d"), {"d": did})
            conn.execute(text("DELETE FROM decision_validity WHERE decision_id = :d"), {"d": did})
            conn.execute(
                text(
                    "DELETE FROM condition_evaluation WHERE condition_id IN "
                    "(SELECT id FROM decision_condition WHERE decision_id = :d)"
                ),
                {"d": did},
            )
            conn.execute(text("DELETE FROM decision_condition WHERE decision_id = :d"), {"d": did})
            conn.execute(text("DELETE FROM decision WHERE id = :d"), {"d": did})

        # Remove seeded requirement trace links, snapshots created by demo-trace, and demo repo.
        conn.execute(
            text(
                "DELETE FROM clarification_question WHERE tenant_id = :t AND snapshot_id IN "
                "(SELECT id FROM intent_snapshot WHERE tenant_id = :t AND change_id = :cid "
                "AND created_by = 'demo-trace-script')"
            ),
            {"t": tenant_id, "cid": change_id},
        )
        conn.execute(
            text(
                "DELETE FROM intent_snapshot WHERE tenant_id = :t AND change_id = :cid "
                "AND created_by = 'demo-trace-script'"
            ),
            {"t": tenant_id, "cid": change_id},
        )
        conn.execute(
            text(
                "DELETE FROM requirement_trace_link WHERE tenant_id = :t AND change_id = :cid "
                "AND evidence_file = 'services/auth_service/revocation.py'"
            ),
            {"t": tenant_id, "cid": change_id},
        )
        repo_ids = [
            r[0]
            for r in conn.execute(
                text("SELECT id FROM repository WHERE tenant_id = :t AND name = :n"),
                {"t": tenant_id, "n": DEMO_REPO_NAME},
            ).all()
        ]
        for rid in repo_ids:
            conn.execute(
                text(
                    "DELETE FROM change_impact WHERE tenant_id = :t AND head_snapshot_id IN "
                    "(SELECT id FROM graph_snapshot WHERE repository_id = :r)"
                ),
                {"t": tenant_id, "r": rid},
            )
            conn.execute(
                text(
                    "DELETE FROM architecture_declaration WHERE snapshot_id IN "
                    "(SELECT id FROM graph_snapshot WHERE repository_id = :r)"
                ),
                {"r": rid},
            )
            conn.execute(
                text(
                    "DELETE FROM graph_edge WHERE snapshot_id IN "
                    "(SELECT id FROM graph_snapshot WHERE repository_id = :r)"
                ),
                {"r": rid},
            )
            conn.execute(
                text(
                    "DELETE FROM graph_node WHERE snapshot_id IN "
                    "(SELECT id FROM graph_snapshot WHERE repository_id = :r)"
                ),
                {"r": rid},
            )
            conn.execute(
                text("DELETE FROM graph_snapshot WHERE repository_id = :r"),
                {"r": rid},
            )
            conn.execute(
                text("DELETE FROM ingest_token WHERE repository_id = :r"),
                {"r": rid},
            )
            conn.execute(text("DELETE FROM repository WHERE id = :r"), {"r": rid})

    print(f"[demo-trace] Reset complete for tenant={tenant_id} change={change_id}.")


def run_demo(*, cloud_id: str, environment: str, issue_key: str, reset: bool) -> int:
    app_url, owner_url = _db_urls()
    tenant_id, change_id = _resolve_target_tenant_and_change(
        owner_url,
        cloud_id=cloud_id,
        environment=environment,
        issue_key=issue_key,
    )

    if reset:
        _reset_demo(owner_url, tenant_id=tenant_id, change_id=change_id)
        return 0

    # Clean previous seeded trace artifacts so re-runs are idempotent.
    _reset_demo(owner_url, tenant_id=tenant_id, change_id=change_id)

    app_engine = create_engine(app_url, pool_pre_ping=True)
    tmp_dir = Path(tempfile.mkdtemp(prefix="odin-demo-trace-"))
    try:
        base_sha, head_sha = create_demo_repo(tmp_dir)
        with tenant_transaction(app_engine, tenant_id) as conn:
            repo_id = UUID(
                str(
                    conn.execute(
                        text(
                            """
                            INSERT INTO repository (
                                tenant_id, source_type, external_id, name
                            ) VALUES (
                                :t, 'local', :ext, :name
                            ) RETURNING id
                            """
                        ),
                        {"t": tenant_id, "ext": "demo-trace-repo", "name": DEMO_REPO_NAME},
                    ).scalar_one()
                )
            )

            base_payload = index_repository(tmp_dir, repository_id=repo_id, commit_sha=base_sha)
            head_payload = index_diff(
                tmp_dir, repository_id=repo_id, base_sha=base_sha, head_sha=head_sha
            )

            base_snap = ingest_snapshot(
                conn,
                tenant_id=tenant_id,
                repository_id=repo_id,
                payload=base_payload,
                actor_id="demo-trace-script",
            )
            head_snap = ingest_snapshot(
                conn,
                tenant_id=tenant_id,
                repository_id=repo_id,
                payload=head_payload,
                actor_id="demo-trace-script",
            )
            compute_and_store_change_impact(
                conn,
                tenant_id=tenant_id,
                change_id=change_id,
                head_snapshot_id=UUID(head_snap["snapshot_id"]),
                base_snapshot_id=UUID(base_snap["snapshot_id"]),
            )

            # Link AC2's implementation symbol (no test covers marker -> state=gap).
            conn.execute(
                text(
                    """
                    INSERT INTO requirement_trace_link (
                        tenant_id, change_id, req_id, target_type, target_key,
                        status, evidence_file, line_start, line_end
                    ) VALUES (
                        :t, :cid, 'KAN-1#AC2', 'code',
                        'services/auth_service/revocation.py::is_token_revoked',
                        'inferred', 'services/auth_service/revocation.py', 3, 4
                    )
                    ON CONFLICT (tenant_id, change_id, req_id, target_type, target_key)
                    DO NOTHING
                    """
                ),
                {"t": tenant_id, "cid": change_id},
            )

            req_data = refresh_requirements_for_change(
                conn,
                tenant_id=tenant_id,
                change_id=change_id,
                actor_id="demo-trace-script",
                actor_type="human",
            )

            # Create a [SEEDED-TRACE] Go decision with `requirements_traced` condition.
            next_ver = int(
                conn.execute(
                    text("SELECT COALESCE(MAX(version), 0) + 1 FROM decision WHERE change_id = :c"),
                    {"c": change_id},
                ).scalar_one()
            )
            dec_id = conn.execute(
                text(
                    """
                    INSERT INTO decision (
                        tenant_id, change_id, version, verdict, rationale, decided_by, status
                    ) VALUES (
                        :t, :c, :v, 'go', :rat, 'demo-trace-script', 'current'
                    ) RETURNING id
                    """
                ),
                {"t": tenant_id, "c": change_id, "v": next_ver, "rat": DEMO_RATIONALE},
            ).scalar_one()
            conn.execute(
                text(
                    """
                    INSERT INTO decision_condition (
                        tenant_id, decision_id, key, type, params, required, baseline
                    ) VALUES (
                        :t, :d, 'all_requirements_traced', 'requirements_traced',
                        CAST(:params AS jsonb), true, '{}'::jsonb
                    )
                    """
                ),
                {
                    "t": tenant_id,
                    "d": dec_id,
                    "params": json.dumps({"allowed_states": ["traced"]}),
                },
            )
            dec = {"id": str(dec_id), "verdict": "go"}
            eval_res = evaluate_decision(
                conn,
                tenant_id=tenant_id,
                decision_id=UUID(dec["id"]),
                trigger_source="manual",
            )

            req_findings = (
                conn.execute(
                    text(
                        """
                        SELECT rule_id, severity, status, title
                        FROM finding
                        WHERE change_id = :cid
                          AND status = 'open'
                          AND rule_id IN ('requirement_ambiguous', 'requirement_untested')
                        ORDER BY rule_id ASC, title ASC
                        """
                    ),
                    {"cid": change_id},
                )
                .mappings()
                .all()
            )
            chain = verify_chain(conn, tenant_id)

        print("=== ContextGuard (odin) — Step 7 Requirements & Traceability Demo ===")
        print(f"Tenant: {tenant_id} | Change: {change_id} ({issue_key})")
        snap = req_data["snapshot"]
        print(f"Intent Snapshot: v{snap['version']} (status={snap['status']})")
        print("\n--- Traceability Matrix ---")
        for row in req_data["traceability"]["rows"]:
            print(
                f"  {row['req_id']}: state={row['state'].upper()} "
                f"| impl={row['implementation']} | tests={row['tests']} | {row['text']}"
            )
        print("\n--- Ambiguity Clarifications ---")
        for cl in req_data["clarifications"]:
            print(
                f"  {cl['req_id']} [{cl['rule_id']}] passage='{cl['passage']}' "
                f"span=[{cl['span_start']},{cl['span_end']})"
            )
            print(f"    Question: {cl['question']}")
            if cl.get("suggested_wording"):
                print(f"    Suggested template: {cl['suggested_wording']}")
        print("\n--- Open Requirement Findings ---")
        for f in req_findings:
            print(f"  [{f['severity'].upper()}] {f['rule_id']}: {f['title']}")
        print("\n--- Orphan Changes ---")
        for o in req_data["traceability"]["orphan_changes"]:
            print(f"  {o['node_key']} (component={o['component']})")
        print("\n--- Decision Evaluation (requirements_traced) ---")
        print(f"  Decision {dec['id']} verdict={dec['verdict']} -> validity={eval_res['validity']}")
        for item in eval_res.get("explanation") or []:
            print(
                f"    {item.get('condition')}: {item.get('from')} -> {item.get('to')} "
                f"({item.get('reason')})"
            )
        print("\n--- Audit Chain Verification ---")
        print(f"  ok={chain.ok} total_events={chain.checked_events}")
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Step 7 requirements & traceability demo")
    parser.add_argument(
        "--cloud-id",
        default=os.environ.get("ODIN_TARGET_CLOUD_ID", DEFAULT_CLOUD_ID),
        help="Target Atlassian cloud_id",
    )
    parser.add_argument(
        "--environment",
        default=os.environ.get("ODIN_TARGET_ENV", DEFAULT_ENV),
        help="Target Forge environment",
    )
    parser.add_argument("--issue-key", default=DEFAULT_ISSUE_KEY)
    parser.add_argument("--reset", action="store_true", help="Remove seeded trace demo records")
    args = parser.parse_args()
    return run_demo(
        cloud_id=args.cloud_id,
        environment=args.environment,
        issue_key=args.issue_key,
        reset=args.reset,
    )


if __name__ == "__main__":
    raise SystemExit(main())
