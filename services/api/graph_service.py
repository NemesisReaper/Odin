"""Dependency graph ingestion, ingest-token auth, impact computation, and finding integration."""

import hashlib
import json
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from odin_dependency_analysis import (
    ArchitectureDeclarationModel,
    GraphEdgeModel,
    GraphNodeModel,
    SkippedFileModel,
    SnapshotIngestPayload,
    compute_blast_radius,
    detect_hidden_dependencies,
    diff_snapshots,
    evaluate_architecture_rules,
)
from odin_evidence.audit import AuditWriter
from sqlalchemy import Engine, text
from sqlalchemy.engine import Connection

from services.api.decisions import evaluate_decision
from services.api.errors import ApiError, ErrorCode

INGEST_TOKEN_PREFIX = "odin_ing_"  # noqa: S105 - token prefix, not a secret
MAX_INGEST_NODES = 25000
MAX_INGEST_EDGES = 60000
_audit = AuditWriter()


@dataclass(frozen=True)
class IngestAuthContext:
    token_id: UUID
    tenant_id: UUID
    repository_id: UUID
    scope: str


def hash_ingest_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def generate_ingest_token() -> tuple[str, str]:
    """Return (raw_token_returned_once, sha256_hash_stored_in_db)."""
    raw = f"{INGEST_TOKEN_PREFIX}{secrets.token_urlsafe(32)}"
    return raw, hash_ingest_token(raw)


def authenticate_ingest_token(engine: Engine, raw_token: str) -> IngestAuthContext:
    """Authenticate an ingest token (`odin_ing_...`). Rejects FIT and agent tokens."""
    if not raw_token or not raw_token.startswith(INGEST_TOKEN_PREFIX):
        raise ApiError(ErrorCode.UNAUTHENTICATED, "Invalid ingest token")
    token_hash = hash_ingest_token(raw_token)
    with engine.connect() as conn:
        row = (
            conn.execute(
                text("SELECT * FROM odin_lookup_ingest_token(:th)"),
                {"th": token_hash},
            )
            .mappings()
            .first()
        )
    if row is None:
        raise ApiError(ErrorCode.UNAUTHENTICATED, "Unknown ingest token")
    if row["revoked_at"] is not None:
        raise ApiError(ErrorCode.UNAUTHENTICATED, "Ingest token has been revoked")
    if row["expires_at"] <= datetime.now(UTC):
        raise ApiError(ErrorCode.UNAUTHENTICATED, "Ingest token has expired")
    if row["scope"] != "graph:write":
        raise ApiError(ErrorCode.INVALID_SCOPE, "Ingest token lacks graph:write scope")
    return IngestAuthContext(
        token_id=UUID(str(row["token_id"])),
        tenant_id=UUID(str(row["tenant_id"])),
        repository_id=UUID(str(row["repository_id"])),
        scope=str(row["scope"]),
    )


def load_snapshot_model(conn: Connection, snapshot_id: UUID) -> SnapshotIngestPayload:
    """Reconstruct a `SnapshotIngestPayload` from Postgres rows for deterministic analysis."""
    snap = (
        conn.execute(
            text(
                "SELECT id, repository_id, commit_sha, parent_sha, indexer_version, "
                "truncated, jira_keys, changed_nodes, skipped_files "
                "FROM graph_snapshot WHERE id = :sid"
            ),
            {"sid": snapshot_id},
        )
        .mappings()
        .first()
    )
    if snap is None:
        raise ApiError(ErrorCode.NOT_FOUND, "Graph snapshot not found")

    node_rows = (
        conn.execute(
            text(
                "SELECT node_key, kind, path, symbol, language, component, line_start, line_end "
                "FROM graph_node WHERE snapshot_id = :sid ORDER BY node_key ASC"
            ),
            {"sid": snapshot_id},
        )
        .mappings()
        .all()
    )
    edge_rows = (
        conn.execute(
            text(
                "SELECT src_key, dst_key, relation, resolution, file, line_start, line_end "
                "FROM graph_edge WHERE snapshot_id = :sid ORDER BY file ASC, line_start ASC"
            ),
            {"sid": snapshot_id},
        )
        .mappings()
        .all()
    )
    arch_row = (
        conn.execute(
            text(
                "SELECT components, allowed_deps, rules "
                "FROM architecture_declaration WHERE snapshot_id = :sid"
            ),
            {"sid": snapshot_id},
        )
        .mappings()
        .first()
    )

    arch = (
        ArchitectureDeclarationModel.model_validate(
            {
                "components": arch_row["components"] or [],
                "allowed_deps": arch_row["allowed_deps"] or {},
                "rules": arch_row["rules"] or [],
            }
        )
        if arch_row is not None
        else None
    )

    return SnapshotIngestPayload(
        repository_id=UUID(str(snap["repository_id"])),
        commit_sha=str(snap["commit_sha"]),
        parent_sha=str(snap["parent_sha"]) if snap["parent_sha"] else None,
        indexer_version=str(snap["indexer_version"]),
        nodes=[GraphNodeModel.model_validate(dict(r)) for r in node_rows],
        edges=[GraphEdgeModel.model_validate(dict(r)) for r in edge_rows],
        changed_nodes=list(snap["changed_nodes"] or []),
        jira_keys=list(snap["jira_keys"] or []),
        architecture=arch,
        truncated=bool(snap["truncated"]),
        skipped_files=[SkippedFileModel.model_validate(s) for s in (snap["skipped_files"] or [])],
    )


def ingest_snapshot(
    conn: Connection,
    *,
    tenant_id: UUID,
    repository_id: UUID,
    payload: SnapshotIngestPayload,
    actor_id: str,
    trace_id: str | None = None,
    request_id: str | None = None,
) -> dict[str, Any]:
    """Idempotently store an immutable graph snapshot and enqueue Change impact jobs."""
    if len(payload.nodes) > MAX_INGEST_NODES or len(payload.edges) > MAX_INGEST_EDGES:
        raise ApiError(
            ErrorCode.PAYLOAD_TOO_LARGE,
            f"Snapshot exceeds limits (max {MAX_INGEST_NODES} nodes, {MAX_INGEST_EDGES} edges)",
        )

    existing = (
        conn.execute(
            text(
                "SELECT id, node_count, edge_count, truncated, jira_keys, created_at "
                "FROM graph_snapshot "
                "WHERE repository_id = :r AND commit_sha = :sha"
            ),
            {"r": repository_id, "sha": payload.commit_sha},
        )
        .mappings()
        .first()
    )
    if existing is not None:
        return {
            "snapshot_id": str(existing["id"]),
            "repository_id": str(repository_id),
            "commit_sha": payload.commit_sha,
            "node_count": int(existing["node_count"]),
            "edge_count": int(existing["edge_count"]),
            "truncated": bool(existing["truncated"]),
            "idempotent_replay": True,
            "linked_change_ids": [],
        }

    snap_id = UUID(
        str(
            conn.execute(
                text(
                    """
                    INSERT INTO graph_snapshot (
                        tenant_id, repository_id, commit_sha, parent_sha, indexer_version,
                        node_count, edge_count, truncated, jira_keys, changed_nodes, skipped_files
                    ) VALUES (
                        :t, :r, :sha, :psha, :ver,
                        :nc, :ec, :trunc, :jkeys, CAST(:cnodes AS jsonb), CAST(:skipped AS jsonb)
                    ) RETURNING id
                    """
                ),
                {
                    "t": tenant_id,
                    "r": repository_id,
                    "sha": payload.commit_sha,
                    "psha": payload.parent_sha,
                    "ver": payload.indexer_version,
                    "nc": len(payload.nodes),
                    "ec": len(payload.edges),
                    "trunc": payload.truncated,
                    "jkeys": payload.jira_keys,
                    "cnodes": json.dumps(payload.changed_nodes),
                    "skipped": json.dumps(
                        [s.model_dump(mode="json") for s in payload.skipped_files]
                    ),
                },
            ).scalar_one()
        )
    )

    if payload.nodes:
        conn.execute(
            text(
                """
                INSERT INTO graph_node (
                    tenant_id, snapshot_id, node_key, kind, path, symbol,
                    language, component, line_start, line_end
                ) VALUES (
                    :t, :sid, :nk, :kind, :path, :sym, :lang, :comp, :ls, :le
                ) ON CONFLICT (tenant_id, snapshot_id, node_key) DO NOTHING
                """
            ),
            [
                {
                    "t": tenant_id,
                    "sid": snap_id,
                    "nk": n.node_key,
                    "kind": n.kind,
                    "path": n.path,
                    "sym": n.symbol,
                    "lang": n.language,
                    "comp": n.component,
                    "ls": n.line_start,
                    "le": n.line_end,
                }
                for n in payload.nodes
            ],
        )

    if payload.edges:
        conn.execute(
            text(
                """
                INSERT INTO graph_edge (
                    tenant_id, snapshot_id, src_key, dst_key, relation,
                    resolution, file, line_start, line_end
                ) VALUES (
                    :t, :sid, :src, :dst, :rel, :res, :file, :ls, :le
                )
                """
            ),
            [
                {
                    "t": tenant_id,
                    "sid": snap_id,
                    "src": e.src_key,
                    "dst": e.dst_key,
                    "rel": e.relation,
                    "res": e.resolution,
                    "file": e.file,
                    "ls": e.line_start,
                    "le": e.line_end,
                }
                for e in payload.edges
            ],
        )

    if payload.architecture is not None:
        conn.execute(
            text(
                """
                INSERT INTO architecture_declaration (
                    tenant_id, snapshot_id, components, allowed_deps, rules
                ) VALUES (
                    :t, :sid, CAST(:comps AS jsonb), CAST(:allowed AS jsonb), CAST(:rules AS jsonb)
                )
                """
            ),
            {
                "t": tenant_id,
                "sid": snap_id,
                "comps": json.dumps(
                    [c.model_dump(mode="json") for c in payload.architecture.components]
                ),
                "allowed": json.dumps(payload.architecture.allowed_deps),
                "rules": json.dumps(
                    [r.model_dump(mode="json") for r in payload.architecture.rules]
                ),
            },
        )

    # Link matching Changes by Jira keys and queue impact computation in worker.
    linked_changes: list[str] = []
    if payload.jira_keys:
        chg_rows = conn.execute(
            text("SELECT id FROM change WHERE source_external_id = ANY(:keys)"),
            {"keys": payload.jira_keys},
        ).scalars()
        for cid in chg_rows:
            cid_uuid = UUID(str(cid))
            linked_changes.append(str(cid_uuid))
            conn.execute(
                text(
                    "UPDATE change SET repository_id = COALESCE(repository_id, :r), "
                    "updated_at = now() WHERE id = :c"
                ),
                {"r": repository_id, "c": cid_uuid},
            )
            conn.execute(
                text(
                    "INSERT INTO job_queue (tenant_id, job_type, status, payload, run_after) "
                    "VALUES (:t, 'compute_change_impact', 'queued', CAST(:p AS jsonb), now())"
                ),
                {
                    "t": tenant_id,
                    "p": json.dumps(
                        {
                            "change_id": str(cid_uuid),
                            "repository_id": str(repository_id),
                            "head_snapshot_id": str(snap_id),
                            "trace_id": trace_id,
                            "request_id": request_id,
                        }
                    ),
                },
            )

    _audit.record(
        conn,
        tenant_id=tenant_id,
        actor_type="system",
        actor_id=actor_id,
        action="graph.snapshot_ingested",
        target_type="graph_snapshot",
        target_id=str(snap_id),
        outcome="success",
        trace_id=trace_id,
        request_id=request_id,
        payload={
            "repository_id": str(repository_id),
            "commit_sha": payload.commit_sha,
            "node_count": len(payload.nodes),
            "edge_count": len(payload.edges),
            "truncated": payload.truncated,
            "linked_changes": linked_changes,
        },
    )

    return {
        "snapshot_id": str(snap_id),
        "repository_id": str(repository_id),
        "commit_sha": payload.commit_sha,
        "node_count": len(payload.nodes),
        "edge_count": len(payload.edges),
        "truncated": payload.truncated,
        "idempotent_replay": False,
        "linked_change_ids": linked_changes,
    }


def _record_code_fact_evidence(
    conn: Connection,
    *,
    tenant_id: UUID,
    change_id: UUID,
    source_external_id: str,
    commit_sha: str,
    excerpt: str,
    provenance: dict[str, Any],
) -> UUID:
    now = datetime.now(UTC)
    content_hash = hashlib.sha256(f"{commit_sha}:{excerpt}".encode()).hexdigest()
    ev_id = UUID(
        str(
            conn.execute(
                text(
                    """
                    INSERT INTO evidence (
                        tenant_id, source_type, source_external_id, source_version,
                        content_hash, excerpt, observed_at, valid_from, evidence_type,
                        confidence, provenance, access_scope, last_verified_at, sync_status
                    ) VALUES (
                        :t, 'dependency_graph', :ext, :ver, :ch, :ex, :now, :now,
                        'code_derived_fact', 1.0, CAST(:prov AS jsonb), 'tenant', :now, 'fresh'
                    ) RETURNING id
                    """
                ),
                {
                    "t": tenant_id,
                    "ext": source_external_id[:200],
                    "ver": commit_sha,
                    "ch": content_hash,
                    "ex": excerpt[:1000],
                    "now": now,
                    "prov": json.dumps(provenance),
                },
            ).scalar_one()
        )
    )
    conn.execute(
        text(
            "INSERT INTO change_evidence (tenant_id, change_id, evidence_id) "
            "VALUES (:t, :c, :e) ON CONFLICT DO NOTHING"
        ),
        {"t": tenant_id, "c": change_id, "e": ev_id},
    )
    return ev_id


def compute_and_store_change_impact(
    conn: Connection,
    *,
    tenant_id: UUID,
    change_id: UUID,
    head_snapshot_id: UUID,
    base_snapshot_id: UUID | None = None,
    max_depth: int = 4,
    trace_id: str | None = None,
    request_id: str | None = None,
) -> dict[str, Any]:
    """Compute blast radius, hidden deps, rule violations -> findings -> decision re-eval."""
    head_snap = load_snapshot_model(conn, head_snapshot_id)

    resolved_base_id = base_snapshot_id
    if resolved_base_id is None and head_snap.parent_sha:
        found = conn.execute(
            text(
                "SELECT id FROM graph_snapshot "
                "WHERE repository_id = :r AND commit_sha = :sha LIMIT 1"
            ),
            {"r": head_snap.repository_id, "sha": head_snap.parent_sha},
        ).scalar_one_or_none()
        if found is not None:
            resolved_base_id = UUID(str(found))

    base_snap = load_snapshot_model(conn, resolved_base_id) if resolved_base_id else None

    blast = compute_blast_radius(head_snap, max_depth=max_depth)
    hidden = detect_hidden_dependencies(head_snap)
    rules_res = evaluate_architecture_rules(head_snap, base_snap)
    g_diff = diff_snapshots(base_snap, head_snap) if base_snap else None

    # Create `code_derived_fact` Evidence and idempotent `finding` rows for NEW rule violations.
    created_findings: list[dict[str, Any]] = []
    for viol in rules_res["new_violations"]:
        edge = viol["edge"]
        excerpt = (
            f"Rule {viol['rule_id']} ({viol['severity']}): {viol['description']} "
            f"[{edge['file']}:{edge['line_start']}-{edge['line_end']}] "
            f"introduced by commit {viol['introduced_by_commit'][:10]}"
        )
        ev_id = _record_code_fact_evidence(
            conn,
            tenant_id=tenant_id,
            change_id=change_id,
            source_external_id=f"{head_snap.repository_id}:rule:{viol['rule_id']}:{viol['fingerprint']}",
            commit_sha=head_snap.commit_sha,
            excerpt=excerpt,
            provenance={
                "snapshot_id": str(head_snapshot_id),
                "rule_id": viol["rule_id"],
                "introduced_by_commit": viol["introduced_by_commit"],
                "edge": edge,
            },
        )
        finding_row = (
            conn.execute(
                text(
                    """
                    INSERT INTO finding (
                        tenant_id, change_id, severity, status, source, title,
                        evidence_ids, fingerprint, rule_id, introduced_by_commit, details
                    ) VALUES (
                        :t, :c, :sev, 'open', 'architecture_rule', :title,
                        ARRAY[:ev]::uuid[], :fp, :rid, :sha, CAST(:det AS jsonb)
                    )
                    ON CONFLICT (tenant_id, change_id, fingerprint)
                    WHERE fingerprint IS NOT NULL
                    DO NOTHING
                    RETURNING id
                    """
                ),
                {
                    "t": tenant_id,
                    "c": change_id,
                    "sev": viol["severity"],
                    "title": excerpt[:200],
                    "ev": ev_id,
                    "fp": viol["fingerprint"],
                    "rid": viol["rule_id"],
                    "sha": viol["introduced_by_commit"],
                    "det": json.dumps(viol),
                },
            )
            .mappings()
            .first()
        )
        if finding_row is not None:
            created_findings.append(
                {
                    "finding_id": str(finding_row["id"]),
                    "rule_id": viol["rule_id"],
                    "severity": viol["severity"],
                    "introduced_by_commit": viol["introduced_by_commit"],
                    "evidence_id": str(ev_id),
                }
            )
            _audit.record(
                conn,
                tenant_id=tenant_id,
                actor_type="system",
                actor_id="odin-graph-analyzer",
                action="graph.architecture_violation_detected",
                target_type="change",
                target_id=str(change_id),
                outcome="success",
                trace_id=trace_id,
                request_id=request_id,
                evidence_ids=[ev_id],
                payload={
                    "finding_id": str(finding_row["id"]),
                    "rule_id": viol["rule_id"],
                    "severity": viol["severity"],
                    "introduced_by_commit": viol["introduced_by_commit"],
                    "file": edge["file"],
                    "line_start": edge["line_start"],
                },
            )

    # Record `code_derived_fact` Evidence for discovered hidden dependencies (capped at 20).
    for hd in hidden["discovered_not_declared"][:20]:
        _record_code_fact_evidence(
            conn,
            tenant_id=tenant_id,
            change_id=change_id,
            source_external_id=(
                f"{head_snap.repository_id}:hidden:{hd['from_component']}->{hd['to_component']}:"
                f"{hd['file']}:{hd['line_start']}"
            ),
            commit_sha=head_snap.commit_sha,
            excerpt=(
                f"Hidden dependency: {hd['from_component']} -> {hd['to_component']} "
                f"({hd['src_key']} -> {hd['dst_key']} at {hd['file']}:{hd['line_start']})"
            ),
            provenance={"snapshot_id": str(head_snapshot_id), "hidden_dependency": hd},
        )

    snap_ts = conn.execute(
        text("SELECT created_at FROM graph_snapshot WHERE id = :sid"),
        {"sid": head_snapshot_id},
    ).scalar_one()

    summary: dict[str, Any] = {
        "repository_id": str(head_snap.repository_id),
        "head_snapshot_id": str(head_snapshot_id),
        "base_snapshot_id": str(resolved_base_id) if resolved_base_id else None,
        "head_commit": head_snap.commit_sha,
        "base_commit": base_snap.commit_sha if base_snap else head_snap.parent_sha,
        "snapshot_created_at": snap_ts.isoformat() if snap_ts else None,
        "indexer_version": head_snap.indexer_version,
        "blast_radius": blast,
        "hidden_dependencies": hidden,
        "violations": rules_res,
        "new_findings_created": created_findings,
        "graph_diff_summary": (
            {
                "edges_added": len(g_diff["edges_added"]),
                "edges_removed": len(g_diff["edges_removed"]),
                "edges_changed": len(g_diff["edges_changed"]),
            }
            if g_diff
            else None
        ),
    }

    impact_id = UUID(
        str(
            conn.execute(
                text(
                    """
                    INSERT INTO change_impact (
                        tenant_id, change_id, repository_id, base_snapshot_id,
                        head_snapshot_id, summary
                    ) VALUES (
                        :t, :c, :r, :bsid, :hsid, CAST(:sum AS jsonb)
                    ) RETURNING id
                    """
                ),
                {
                    "t": tenant_id,
                    "c": change_id,
                    "r": head_snap.repository_id,
                    "bsid": resolved_base_id,
                    "hsid": head_snapshot_id,
                    "sum": json.dumps(summary),
                },
            ).scalar_one()
        )
    )

    _audit.record(
        conn,
        tenant_id=tenant_id,
        actor_type="system",
        actor_id="odin-graph-analyzer",
        action="graph.impact_computed",
        target_type="change",
        target_id=str(change_id),
        outcome="success",
        trace_id=trace_id,
        request_id=request_id,
        payload={
            "impact_id": str(impact_id),
            "head_commit": head_snap.commit_sha,
            "total_impacted": blast["counts"]["total_impacted"],
            "hidden_deps": len(hidden["discovered_not_declared"]),
            "new_violations": len(rules_res["new_violations"]),
        },
    )

    # Trigger re-evaluation on all current decisions for this Change (so `no_open_findings` flips!).
    dec_ids = conn.execute(
        text("SELECT id FROM decision WHERE change_id = :c AND status = 'current'"),
        {"c": change_id},
    ).scalars()
    for did in dec_ids:
        evaluate_decision(
            conn,
            tenant_id=tenant_id,
            decision_id=UUID(str(did)),
            trigger_source="event",
        )

    return {"impact_id": str(impact_id), **summary}
