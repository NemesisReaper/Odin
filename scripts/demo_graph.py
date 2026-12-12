#!/usr/bin/env python3
"""End-to-end Dependency Graph & Blast Radius demo on the real KAN-1 Change.

Demonstrates:
  1. Builds the 2-commit throwaway repo (`scripts/make_demo_repo.py`).
  2. Seeds a clearly labelled `[SEEDED]` Go decision on KAN-1 with `no_open_findings` -> `valid`.
  3. Runs `odin-index` on Commit 1 (base) and `index_diff` on Commit 1..2 (head, KAN-1).
  4. Ingests both snapshots, runs the worker (`compute_change_impact`), and prints:
     - Blast radius with expandable edge paths
     - Hidden dependency (`api-gateway -> auth-service`) with exact file:line
     - Architecture rule violation (`no-gateway-to-auth-internals`) attributed to head commit
     - Open finding created
     - Decision validity flip (`valid -> invalid`) with exact explanation
     - Audit chain verify (`ok=True`)

Strict site tenant targeting (`--cloud-id` / `ODIN_TARGET_CLOUD_ID`); fails loudly if missing.
Idempotent and resettable via `make demo-graph-reset`.
"""

import argparse
import json
import os
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID

from odin_dependency_analysis import index_diff, index_repository
from odin_evidence.audit import verify_chain
from sqlalchemy import Engine, create_engine, text

from scripts.make_demo_repo import create_demo_repo
from services.api.db import tenant_transaction
from services.api.decisions import evaluate_decision, get_decision_detail
from services.api.graph_service import ingest_snapshot
from services.api.worker import process_one_job

DEFAULT_CLOUD_ID = "28367dde-5b10-4ac7-9898-7177f80e8ef3"
DEFAULT_ENVIRONMENT = "DEVELOPMENT"
SEED_TAG = "[SEEDED-GRAPH]"
DEMO_REPO_SLUG = "demo-auth-gateway-seeded"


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


def _find_kan1(owner_eng: Engine, *, cloud_id: str, environment: str) -> tuple[UUID, UUID]:
    tid = _resolve_site_tenant(owner_eng, cloud_id=cloud_id, environment=environment)
    with owner_eng.connect() as conn:
        cid = conn.execute(
            text(
                "SELECT id FROM change "
                "WHERE tenant_id = :t AND source_external_id = 'KAN-1' LIMIT 1"
            ),
            {"t": tid},
        ).scalar_one_or_none()
    if cid is None:
        raise RuntimeError(
            f"No KAN-1 Change found for tenant {tid} (cloud_id={cloud_id!r}). "
            "Open the KAN-1 panel in Jira first."
        )
    return tid, UUID(str(cid))


def reset_demo(*, cloud_id: str, environment: str) -> None:
    owner_eng = _owner_engine()
    tid = _resolve_site_tenant(owner_eng, cloud_id=cloud_id, environment=environment)
    with owner_eng.begin() as conn:
        immut_tables = (
            "change_impact",
            "architecture_declaration",
            "graph_edge",
            "graph_node",
            "graph_snapshot",
            "condition_evaluation",
            "decision_validity",
            "decision_condition",
            "decision",
        )
        for tbl in immut_tables:
            conn.execute(text(f"ALTER TABLE {tbl} DISABLE TRIGGER ALL"))

        repo_ids = [
            r[0]
            for r in conn.execute(
                text("SELECT id FROM repository WHERE tenant_id = :t AND slug = :slug"),
                {"t": tid, "slug": DEMO_REPO_SLUG},
            ).all()
        ]
        if repo_ids:
            conn.execute(
                text(
                    "UPDATE change SET repository_id = NULL "
                    "WHERE tenant_id = :t AND repository_id = ANY(:rids)"
                ),
                {"t": tid, "rids": repo_ids},
            )
            conn.execute(
                text(
                    "DELETE FROM change_impact WHERE tenant_id = :t AND repository_id = ANY(:rids)"
                ),
                {"t": tid, "rids": repo_ids},
            )
            snap_ids = [
                r[0]
                for r in conn.execute(
                    text(
                        "SELECT id FROM graph_snapshot "
                        "WHERE tenant_id = :t AND repository_id = ANY(:rids)"
                    ),
                    {"t": tid, "rids": repo_ids},
                ).all()
            ]
            if snap_ids:
                conn.execute(
                    text(
                        "DELETE FROM architecture_declaration "
                        "WHERE tenant_id = :t AND snapshot_id = ANY(:sids)"
                    ),
                    {"t": tid, "sids": snap_ids},
                )
                conn.execute(
                    text(
                        "DELETE FROM graph_edge WHERE tenant_id = :t AND snapshot_id = ANY(:sids)"
                    ),
                    {"t": tid, "sids": snap_ids},
                )
                conn.execute(
                    text(
                        "DELETE FROM graph_node WHERE tenant_id = :t AND snapshot_id = ANY(:sids)"
                    ),
                    {"t": tid, "sids": snap_ids},
                )
                conn.execute(
                    text("DELETE FROM graph_snapshot WHERE tenant_id = :t AND id = ANY(:sids)"),
                    {"t": tid, "sids": snap_ids},
                )
            conn.execute(
                text(
                    "DELETE FROM ingest_token WHERE tenant_id = :t AND repository_id = ANY(:rids)"
                ),
                {"t": tid, "rids": repo_ids},
            )
            conn.execute(
                text("DELETE FROM repository WHERE tenant_id = :t AND id = ANY(:rids)"),
                {"t": tid, "rids": repo_ids},
            )

        conn.execute(
            text(
                "DELETE FROM finding "
                "WHERE tenant_id = :t AND rule_id = 'no-gateway-to-auth-internals'"
            ),
            {"t": tid},
        )
        ev_ids = [
            r[0]
            for r in conn.execute(
                text(
                    "SELECT id FROM evidence WHERE tenant_id = :t "
                    "AND source_type = 'dependency_graph'"
                ),
                {"t": tid},
            ).all()
        ]
        if ev_ids:
            conn.execute(
                text(
                    "DELETE FROM change_evidence WHERE tenant_id = :t AND evidence_id = ANY(:eids)"
                ),
                {"t": tid, "eids": ev_ids},
            )
            conn.execute(
                text("DELETE FROM evidence WHERE tenant_id = :t AND id = ANY(:eids)"),
                {"t": tid, "eids": ev_ids},
            )

        dec_ids = [
            r[0]
            for r in conn.execute(
                text("SELECT id FROM decision WHERE tenant_id = :t AND rationale LIKE :pat"),
                {"t": tid, "pat": f"%{SEED_TAG}%"},
            ).all()
        ]
        if dec_ids:
            conn.execute(
                text(
                    "DELETE FROM reassessment_task WHERE tenant_id = :t AND decision_id = ANY(:ids)"
                ),
                {"t": tid, "ids": dec_ids},
            )
            conn.execute(
                text(
                    "DELETE FROM condition_evaluation "
                    "WHERE tenant_id = :t AND decision_id = ANY(:ids)"
                ),
                {"t": tid, "ids": dec_ids},
            )
            conn.execute(
                text(
                    "DELETE FROM decision_validity WHERE tenant_id = :t AND decision_id = ANY(:ids)"
                ),
                {"t": tid, "ids": dec_ids},
            )
            conn.execute(
                text(
                    "DELETE FROM decision_condition "
                    "WHERE tenant_id = :t AND decision_id = ANY(:ids)"
                ),
                {"t": tid, "ids": dec_ids},
            )
            conn.execute(
                text("DELETE FROM decision WHERE tenant_id = :t AND id = ANY(:ids)"),
                {"t": tid, "ids": dec_ids},
            )

        for tbl in immut_tables:
            conn.execute(text(f"ALTER TABLE {tbl} ENABLE TRIGGER ALL"))

    print(
        f"demo-graph-reset: removed seeded graph snapshots, impacts, findings, "
        f"and decisions for tenant {tid}."
    )


def run_demo(*, cloud_id: str, environment: str) -> int:
    app_eng = _app_engine()
    owner_eng = _owner_engine()

    tenant_id, change_id = _find_kan1(owner_eng, cloud_id=cloud_id, environment=environment)
    reset_demo(cloud_id=cloud_id, environment=environment)

    print("\n=== ContextGuard (odin) Dependency Graph & Blast Radius Demo ===")
    print(f"Tenant: {tenant_id} (cloud_id={cloud_id}, env={environment})")
    print(f"Change: {change_id} (KAN-1)\n")

    now = datetime.now(UTC)
    with tenant_transaction(app_eng, tenant_id) as conn:
        # 1. Register logical demo repo.
        repo_id = UUID(
            str(
                conn.execute(
                    text(
                        "INSERT INTO repository (tenant_id, source_type, external_id, slug, name) "
                        "VALUES (:t, 'local', :slug, :slug, 'Demo Auth + Gateway [SEEDED-GRAPH]') "
                        "RETURNING id"
                    ),
                    {"t": tenant_id, "slug": DEMO_REPO_SLUG},
                ).scalar_one()
            )
        )

        # 2. Seed a Go decision on KAN-1 using `no_open_findings` (max_severity: medium) -> valid!
        max_ver = int(
            conn.execute(
                text("SELECT COALESCE(MAX(version), 0) FROM decision WHERE change_id = :c"),
                {"c": change_id},
            ).scalar_one()
        )
        dec_id = UUID(
            str(
                conn.execute(
                    text(
                        "INSERT INTO decision (tenant_id, change_id, version, verdict, rationale, "
                        "decided_by, decided_at, valid_from, status) "
                        "VALUES (:t, :c, :ver, 'go', :rat, 'demo-human', :now, :now, 'current') "
                        "RETURNING id"
                    ),
                    {
                        "t": tenant_id,
                        "c": change_id,
                        "ver": max_ver + 1,
                        "rat": f"Ship auth claims update cleanly {SEED_TAG}",
                        "now": now,
                    },
                ).scalar_one()
            )
        )
        conn.execute(
            text(
                "INSERT INTO decision_condition "
                "(tenant_id, decision_id, key, type, params, required, baseline) "
                "VALUES (:t, :did, 'no_arch_findings', 'no_open_findings', "
                "CAST(:p AS jsonb), true, '{}'::jsonb)"
            ),
            {
                "t": tenant_id,
                "did": dec_id,
                "p": json.dumps({"max_severity": "medium"}),
            },
        )
        init_eval = evaluate_decision(
            conn, tenant_id=tenant_id, decision_id=dec_id, trigger_source="manual"
        )
        print(
            f"[1] Seeded Go decision ({dec_id}) with no_open_findings "
            f"-> validity={init_eval['validity']}"
        )

    # 3. Build throwaway 2-commit git repo and run local Tree-sitter indexer!
    with tempfile.TemporaryDirectory(prefix="odin-demo-repo-") as tmp:
        repo_dir = Path(tmp)
        base_sha, head_sha = create_demo_repo(repo_dir)
        base_snap = index_repository(repo_dir, repository_id=repo_id, commit_sha=base_sha)
        head_snap = index_diff(
            repo_dir, repository_id=repo_id, base_sha=base_sha, head_sha=head_sha
        )

    print(
        f"[2] Indexed demo repo: base={base_sha[:10]} ({len(base_snap.nodes)} nodes, "
        f"{len(base_snap.edges)} edges) -> head={head_sha[:10]} ({len(head_snap.nodes)} nodes, "
        f"{len(head_snap.edges)} edges, jira_keys={head_snap.jira_keys})"
    )

    with tenant_transaction(app_eng, tenant_id) as conn:
        ingest_snapshot(
            conn,
            tenant_id=tenant_id,
            repository_id=repo_id,
            payload=base_snap,
            actor_id="demo-graph-indexer",
        )
        head_res = ingest_snapshot(
            conn,
            tenant_id=tenant_id,
            repository_id=repo_id,
            payload=head_snap,
            actor_id="demo-graph-indexer",
        )
    print(f"[3] Ingested base + head snapshots (linked_change_ids={head_res['linked_change_ids']})")

    # 4. Run worker to compute impact, create findings, and re-evaluate decisions.
    while process_one_job(app_eng, "demo-graph-worker"):
        pass

    with tenant_transaction(app_eng, tenant_id) as conn:
        imp_row = (
            conn.execute(
                text(
                    "SELECT summary FROM change_impact WHERE change_id = :c "
                    "ORDER BY computed_at DESC LIMIT 1"
                ),
                {"c": change_id},
            )
            .mappings()
            .one()
        )
        summary = dict(imp_row["summary"])
        blast = summary["blast_radius"]
        print(f"[4] Blast radius (counts={blast['counts']}):")
        for imp in blast["impacts"]:
            print(
                f"    - {imp['node_key']} [{imp['category']}, {imp['weakest_resolution']}, "
                f"depth={imp['depth']}, component={imp['component']}, owner={imp['owner']}]"
            )
            for edge in imp["path_edges"]:
                print(
                    f"        path: {edge['src_key']} -[{edge['relation']}]-> {edge['dst_key']} "
                    f"({edge['file']}:{edge['line_start']}-{edge['line_end']})"
                )

        print("[5] Hidden dependencies (discovered_not_declared):")
        for hd in summary["hidden_dependencies"]["discovered_not_declared"]:
            print(
                f"    - {hd['from_component']} -> {hd['to_component']} "
                f"at {hd['file']}:{hd['line_start']}"
            )

        print("[6] New architecture violations:")
        for viol in summary["violations"]["new_violations"]:
            e = viol["edge"]
            print(
                f"    - rule={viol['rule_id']} ({viol['severity']}): {viol['description']} "
                f"at {e['file']}:{e['line_start']} | "
                f"introduced_by_commit={viol['introduced_by_commit']}"
            )

        dec_after = get_decision_detail(conn, dec_id)
        print(
            f"[7] Decision after impact => validity={dec_after['validity']} "
            f"(verdict unchanged: {dec_after['verdict']})"
        )
        for ex in dec_after["explanation"]:
            print(
                f"    Explanation: {ex['condition']}: {ex['from']} -> {ex['to']} ({ex['reason']})"
            )

        verify = verify_chain(conn, tenant_id)
        print(
            f"[8] Audit chain verify -> ok={verify.ok}, checked_events={verify.checked_events}, "
            f"broken_seq={verify.broken_seq}\n"
        )
        return 0 if verify.ok and dec_after["validity"] == "invalid" else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="ContextGuard dependency graph demo")
    parser.add_argument("--reset", action="store_true")
    parser.add_argument(
        "--cloud-id",
        default=os.environ.get("ODIN_TARGET_CLOUD_ID", DEFAULT_CLOUD_ID),
    )
    parser.add_argument(
        "--environment",
        default=os.environ.get("ODIN_TARGET_ENVIRONMENT", DEFAULT_ENVIRONMENT),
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
