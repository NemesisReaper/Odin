"""Requirements extraction, ambiguity clarifications, and traceability service (Step 7)."""

import hashlib
import json
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from odin_evidence.audit import AuditWriter
from odin_intent import (
    RequirementItemModel,
    compute_criteria_diff,
    compute_traceability_matrix,
    detect_ambiguities,
    parse_issue_intent,
)
from sqlalchemy import text
from sqlalchemy.engine import Connection

from services.api.errors import ApiError, ErrorCode
from services.api.log import get_request_id, get_trace_id

_audit = AuditWriter()

# Configurable severities for requirement findings.
AMBIGUITY_FINDING_SEVERITY_DEFAULT = "high"
UNTESTED_FINDING_SEVERITY = "high"


def _fingerprint(key: str) -> str:
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:40]


def _get_change_row(conn: Connection, change_id: UUID) -> dict[str, Any]:
    row = (
        conn.execute(
            text(
                "SELECT id, source_type, source_external_id, title, source_version "
                "FROM change WHERE id = :id"
            ),
            {"id": change_id},
        )
        .mappings()
        .first()
    )
    if row is None:
        raise ApiError(ErrorCode.NOT_FOUND, "Change not found")
    return dict(row)


def _get_latest_snapshot(conn: Connection, change_id: UUID) -> dict[str, Any] | None:
    row = (
        conn.execute(
            text(
                """
                SELECT id, tenant_id, change_id, version, source_evidence_id,
                       source_version, normalized_text_hash, goal, non_goals,
                       constraints, requirements, criteria_diff, status,
                       confirmed_by, confirmed_at, created_by, created_at, updated_at
                FROM intent_snapshot
                WHERE change_id = :cid
                ORDER BY version DESC
                LIMIT 1
                """
            ),
            {"cid": change_id},
        )
        .mappings()
        .first()
    )
    return dict(row) if row is not None else None


def _serialize_snapshot(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(row["id"]),
        "change_id": str(row["change_id"]),
        "version": int(row["version"]),
        "source_evidence_id": (
            str(row["source_evidence_id"]) if row.get("source_evidence_id") else None
        ),
        "source_version": row.get("source_version"),
        "normalized_text_hash": row["normalized_text_hash"],
        "goal": row.get("goal"),
        "non_goals": list(row.get("non_goals") or []),
        "constraints": list(row.get("constraints") or []),
        "requirements": list(row.get("requirements") or []),
        "criteria_diff": dict(row.get("criteria_diff") or {}),
        "status": row["status"],
        "confirmed_by": row.get("confirmed_by"),
        "confirmed_at": row["confirmed_at"].isoformat() if row.get("confirmed_at") else None,
        "created_by": row["created_by"],
        "created_at": row["created_at"].isoformat(),
        "updated_at": row["updated_at"].isoformat(),
    }


def _serialize_clarification(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(row["id"]),
        "snapshot_id": str(row["snapshot_id"]),
        "change_id": str(row["change_id"]),
        "req_id": row["req_id"],
        "rule_id": row["rule_id"],
        "severity": row["severity"],
        "passage": row["passage"],
        "span_start": int(row["span_start"]),
        "span_end": int(row["span_end"]),
        "question": row["question"],
        "suggested_wording": row.get("suggested_wording"),
        "status": row["status"],
        "resolution_note": row.get("resolution_note"),
        "resolved_by": row.get("resolved_by"),
        "resolved_at": row["resolved_at"].isoformat() if row.get("resolved_at") else None,
        "created_at": row["created_at"].isoformat(),
    }


def _load_graph_data_for_change(
    conn: Connection,
    *,
    change_id: UUID,
    issue_key: str,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    """Return `(covers_edges, changed_nodes, dep_edges)` from the latest snapshot."""
    # Prefer the snapshot referenced by `change_impact`, fallback to latest `graph_snapshot`
    # mentioning `issue_key` in `jira_keys`.
    impact = (
        conn.execute(
            text(
                """
                SELECT head_snapshot_id, summary
                FROM change_impact
                WHERE change_id = :cid
                ORDER BY computed_at DESC
                LIMIT 1
                """
            ),
            {"cid": change_id},
        )
        .mappings()
        .first()
    )

    head_snapshot_id: UUID | None = None
    changed_keys: list[str] = []
    commit_sha: str | None = None

    if impact is not None:
        head_snapshot_id = UUID(str(impact["head_snapshot_id"]))
        summary = dict(impact["summary"] or {})
        raw_changed = summary.get("changed_nodes") or []
        if isinstance(raw_changed, list):
            changed_keys = [str(k) for k in raw_changed]
        commit_sha = summary.get("head_commit")

    if head_snapshot_id is None:
        snap = (
            conn.execute(
                text(
                    """
                    SELECT id, commit_sha
                    FROM graph_snapshot
                    WHERE :key = ANY(jira_keys)
                    ORDER BY created_at DESC
                    LIMIT 1
                    """
                ),
                {"key": issue_key.upper()},
            )
            .mappings()
            .first()
        )
        if snap is not None:
            head_snapshot_id = UUID(str(snap["id"]))
            commit_sha = snap["commit_sha"]

    if head_snapshot_id is None:
        return [], [], []

    snap_meta = (
        conn.execute(
            text("SELECT commit_sha, changed_nodes FROM graph_snapshot WHERE id = :sid"),
            {"sid": head_snapshot_id},
        )
        .mappings()
        .first()
    )
    if snap_meta is not None:
        if commit_sha is None:
            commit_sha = snap_meta["commit_sha"]
        if not changed_keys and isinstance(snap_meta["changed_nodes"], list):
            changed_keys = [str(k) for k in snap_meta["changed_nodes"]]

    covers_rows = (
        conn.execute(
            text(
                """
                SELECT src_key, dst_key, file, line_start, line_end
                FROM graph_edge
                WHERE snapshot_id = :sid AND relation = 'covers'
                ORDER BY file ASC, line_start ASC
                """
            ),
            {"sid": head_snapshot_id},
        )
        .mappings()
        .all()
    )
    covers_edges = [dict(r) for r in covers_rows]

    dep_rows = (
        conn.execute(
            text(
                """
                SELECT src_key, dst_key, relation, resolution, file, line_start, line_end
                FROM graph_edge
                WHERE snapshot_id = :sid AND relation IN ('imports', 'calls', 'references')
                """
            ),
            {"sid": head_snapshot_id},
        )
        .mappings()
        .all()
    )
    dep_edges = [dict(r) for r in dep_rows]

    changed_nodes: list[dict[str, Any]] = []
    if changed_keys:
        node_rows = (
            conn.execute(
                text(
                    """
                    SELECT node_key, kind, path, symbol, language, component, line_start, line_end
                    FROM graph_node
                    WHERE snapshot_id = :sid AND node_key = ANY(:keys)
                    ORDER BY node_key ASC
                    """
                ),
                {"sid": head_snapshot_id, "keys": changed_keys},
            )
            .mappings()
            .all()
        )
        for nr in node_rows:
            d = dict(nr)
            d["commit_sha"] = commit_sha
            changed_nodes.append(d)

    return covers_edges, changed_nodes, dep_edges


def compute_change_traceability(
    conn: Connection,
    *,
    tenant_id: UUID,
    change_id: UUID,
) -> dict[str, Any] | None:
    """Compute the deterministic traceability matrix for a Change's latest intent snapshot."""
    change = _get_change_row(conn, change_id)
    snap = _get_latest_snapshot(conn, change_id)
    if snap is None:
        return None

    criteria = [RequirementItemModel.model_validate(r) for r in (snap["requirements"] or [])]
    open_clar_rows = (
        conn.execute(
            text(
                """
                SELECT DISTINCT req_id
                FROM clarification_question
                WHERE snapshot_id = :sid AND status = 'open'
                """
            ),
            {"sid": snap["id"]},
        )
        .scalars()
        .all()
    )
    open_clar_ids = {str(r).upper() for r in open_clar_rows}

    covers_edges, changed_nodes, dep_edges = _load_graph_data_for_change(
        conn,
        change_id=change_id,
        issue_key=change["source_external_id"],
    )

    explicit_links = [
        dict(r)
        for r in conn.execute(
            text(
                """
                SELECT req_id, target_type, target_key, status, evidence_file, line_start, line_end
                FROM requirement_trace_link
                WHERE change_id = :cid
                """
            ),
            {"cid": change_id},
        )
        .mappings()
        .all()
    ]

    has_test_result = bool(
        conn.execute(
            text(
                """
                SELECT 1
                FROM evidence e
                JOIN change_evidence ce
                  ON ce.evidence_id = e.id AND ce.tenant_id = e.tenant_id
                WHERE ce.change_id = :cid
                  AND e.evidence_type = 'test_result'
                  AND e.valid_until IS NULL
                LIMIT 1
                """
            ),
            {"cid": change_id},
        ).scalar_one_or_none()
    )

    matrix = compute_traceability_matrix(
        issue_key=change["source_external_id"],
        criteria=criteria,
        open_clarification_req_ids=open_clar_ids,
        covers_edges=covers_edges,
        changed_nodes=changed_nodes,
        graph_edges=dep_edges,
        explicit_code_links=explicit_links,
        has_test_result_evidence=has_test_result,
        snapshot_id=str(snap["id"]),
        snapshot_version=int(snap["version"]),
    )
    return matrix.model_dump()


def _upsert_requirement_finding(
    conn: Connection,
    *,
    tenant_id: UUID,
    change_id: UUID,
    rule_id: str,
    severity: str,
    title: str,
    source: str,
    fingerprint: str,
    evidence_ids: list[UUID],
    details: dict[str, Any],
) -> None:
    existing = (
        conn.execute(
            text(
                "SELECT id, status FROM finding "
                "WHERE change_id = :cid AND fingerprint = :fp LIMIT 1"
            ),
            {"cid": change_id, "fp": fingerprint},
        )
        .mappings()
        .first()
    )
    if existing is not None:
        if existing["status"] != "open":
            conn.execute(
                text(
                    "UPDATE finding SET status = 'open', severity = :sev, title = :title, "
                    "details = CAST(:det AS jsonb), updated_at = now() WHERE id = :id"
                ),
                {
                    "id": existing["id"],
                    "sev": severity,
                    "title": title,
                    "det": json.dumps(details, ensure_ascii=False),
                },
            )
        return

    conn.execute(
        text(
            """
            INSERT INTO finding (
                tenant_id, change_id, severity, status, source, title,
                evidence_ids, rule_id, fingerprint, details
            ) VALUES (
                :t, :cid, :sev, 'open', :src, :title,
                :eids, :rid, :fp, CAST(:det AS jsonb)
            )
            """
        ),
        {
            "t": tenant_id,
            "cid": change_id,
            "sev": severity,
            "src": source,
            "title": title,
            "eids": evidence_ids,
            "rid": rule_id,
            "fp": fingerprint,
            "det": json.dumps(details, ensure_ascii=False),
        },
    )


def sync_requirement_findings(
    conn: Connection,
    *,
    tenant_id: UUID,
    change_id: UUID,
    snapshot_id: UUID,
    evidence_id: UUID | None,
) -> dict[str, Any] | None:
    """Sync idempotent `requirement_ambiguous` and `requirement_untested` findings."""
    eids = [evidence_id] if evidence_id else []
    active_fps: set[str] = set()

    # 1. Ambiguous requirement findings for open clarifications on this snapshot.
    open_clars = (
        conn.execute(
            text(
                """
                SELECT id, req_id, rule_id, severity, passage, span_start, span_end, question
                FROM clarification_question
                WHERE snapshot_id = :sid AND status = 'open'
                """
            ),
            {"sid": snapshot_id},
        )
        .mappings()
        .all()
    )
    ambiguous_req_ids: set[str] = set()
    for cl in open_clars:
        ambiguous_req_ids.add(str(cl["req_id"]).upper())
        fp = _fingerprint(
            f"req_ambiguous:{change_id}:{cl['req_id']}:{cl['rule_id']}:"
            f"{cl['span_start']}:{cl['span_end']}"
        )
        active_fps.add(fp)
        _upsert_requirement_finding(
            conn,
            tenant_id=tenant_id,
            change_id=change_id,
            rule_id="requirement_ambiguous",
            severity=str(cl["severity"] or AMBIGUITY_FINDING_SEVERITY_DEFAULT),
            title=f"Ambiguous requirement {cl['req_id']}: '{cl['passage']}' ({cl['rule_id']})",
            source="requirements_ambiguity",
            fingerprint=fp,
            evidence_ids=eids,
            details={
                "req_id": cl["req_id"],
                "detector_rule": cl["rule_id"],
                "passage": cl["passage"],
                "clarification_id": str(cl["id"]),
            },
        )

    # 2. Untested requirement findings from traceability matrix.
    #    Collapse duplicates: a criterion already flagged ambiguous does NOT also emit
    #    `requirement_untested`.
    matrix = compute_change_traceability(conn, tenant_id=tenant_id, change_id=change_id)
    if matrix is not None:
        for row in matrix.get("rows", []):
            if row["tests"] == "none" and str(row["req_id"]).upper() not in ambiguous_req_ids:
                fp = _fingerprint(f"req_untested:{change_id}:{row['req_id']}")
                active_fps.add(fp)
                _upsert_requirement_finding(
                    conn,
                    tenant_id=tenant_id,
                    change_id=change_id,
                    rule_id="requirement_untested",
                    severity=UNTESTED_FINDING_SEVERITY,
                    title=f"Untested requirement {row['req_id']}: no covers marker found",
                    source="requirements_traceability",
                    fingerprint=fp,
                    evidence_ids=eids,
                    details={
                        "req_id": row["req_id"],
                        "implementation": row["implementation"],
                        "state": row["state"],
                    },
                )

    # 3. Resolve stale requirement findings that are no longer active.
    existing_req_findings = (
        conn.execute(
            text(
                """
                SELECT id, fingerprint
                FROM finding
                WHERE change_id = :cid
                  AND status = 'open'
                  AND rule_id IN ('requirement_ambiguous', 'requirement_untested')
                """
            ),
            {"cid": change_id},
        )
        .mappings()
        .all()
    )
    for ef in existing_req_findings:
        if ef["fingerprint"] not in active_fps:
            conn.execute(
                text("UPDATE finding SET status = 'resolved', updated_at = now() WHERE id = :id"),
                {"id": ef["id"]},
            )

    return matrix


def refresh_requirements_for_change(
    conn: Connection,
    *,
    tenant_id: UUID,
    change_id: UUID,
    actor_id: str,
    actor_type: str,
) -> dict[str, Any]:
    """Re-derive versioned intent snapshot and clarifications from latest Jira evidence."""
    from services.api.decisions import reevaluate_decisions_for_change

    change = _get_change_row(conn, change_id)
    ev = (
        conn.execute(
            text(
                """
                SELECT e.id, e.excerpt, e.source_version, e.observed_at
                FROM evidence e
                JOIN change_evidence ce
                  ON ce.evidence_id = e.id AND ce.tenant_id = e.tenant_id
                WHERE ce.change_id = :cid
                  AND e.source_type = 'jira_issue'
                  AND e.source_external_id = :key
                  AND e.valid_until IS NULL
                ORDER BY e.observed_at DESC
                LIMIT 1
                """
            ),
            {"cid": change_id, "key": change["source_external_id"]},
        )
        .mappings()
        .first()
    )
    if ev is None:
        raise ApiError(
            ErrorCode.NOT_FOUND,
            "No Jira issue evidence found for this Change. Refresh Jira sources first.",
        )

    ev_id = UUID(str(ev["id"]))
    parsed = parse_issue_intent(
        issue_key=change["source_external_id"],
        normalized_text=str(ev["excerpt"] or ""),
        evidence_id=str(ev_id),
        source_version=ev["source_version"],
    )

    prev_snap = _get_latest_snapshot(conn, change_id)
    created_new = False

    if (
        prev_snap is not None
        and prev_snap["normalized_text_hash"] == parsed.normalized_text_hash
        and prev_snap["source_version"] == parsed.source_version
    ):
        snap_row = prev_snap
    else:
        created_new = True
        prev_version = int(prev_snap["version"]) if prev_snap is not None else 0
        new_version = prev_version + 1
        old_criteria = (
            [RequirementItemModel.model_validate(r) for r in (prev_snap["requirements"] or [])]
            if prev_snap is not None
            else []
        )
        diff = (
            compute_criteria_diff(old_criteria, parsed.acceptance_criteria).model_dump()
            if prev_snap is not None
            else {}
        )
        new_status = "draft"
        if prev_snap is not None and prev_snap["status"] == "confirmed":
            new_status = "needs_reconfirmation"
            conn.execute(
                text(
                    "UPDATE intent_snapshot SET status = 'needs_reconfirmation', "
                    "updated_at = now() WHERE id = :id"
                ),
                {"id": prev_snap["id"]},
            )

        snap_row = dict(
            conn.execute(
                text(
                    """
                    INSERT INTO intent_snapshot (
                        tenant_id, change_id, version, source_evidence_id, source_version,
                        normalized_text_hash, goal, non_goals, constraints,
                        requirements, criteria_diff, status, created_by
                    ) VALUES (
                        :t, :cid, :ver, :evid, :sver, :nhash, :goal,
                        CAST(:ng AS jsonb), CAST(:cons AS jsonb),
                        CAST(:reqs AS jsonb), CAST(:diff AS jsonb), :st, :by
                    )
                    RETURNING id, tenant_id, change_id, version, source_evidence_id,
                              source_version, normalized_text_hash, goal, non_goals,
                              constraints, requirements, criteria_diff, status,
                              confirmed_by, confirmed_at, created_by, created_at, updated_at
                    """
                ),
                {
                    "t": tenant_id,
                    "cid": change_id,
                    "ver": new_version,
                    "evid": ev_id,
                    "sver": parsed.source_version,
                    "nhash": parsed.normalized_text_hash,
                    "goal": parsed.goal,
                    "ng": json.dumps(parsed.non_goals, ensure_ascii=False),
                    "cons": json.dumps(parsed.constraints, ensure_ascii=False),
                    "reqs": json.dumps(
                        [c.model_dump() for c in parsed.acceptance_criteria],
                        ensure_ascii=False,
                    ),
                    "diff": json.dumps(diff, ensure_ascii=False),
                    "st": new_status,
                    "by": actor_id,
                },
            )
            .mappings()
            .one()
        )

        # Detect ambiguities deterministically and persist clarification questions.
        ambiguities = detect_ambiguities(parsed.acceptance_criteria)
        for amb in ambiguities:
            conn.execute(
                text(
                    """
                    INSERT INTO clarification_question (
                        tenant_id, snapshot_id, change_id, req_id, rule_id, severity,
                        passage, span_start, span_end, question, suggested_wording, status
                    ) VALUES (
                        :t, :sid, :cid, :rid, :rule, :sev,
                        :passage, :ss, :se, :q, :sug, 'open'
                    )
                    ON CONFLICT (tenant_id, snapshot_id, req_id, rule_id, span_start, span_end)
                    DO NOTHING
                    """
                ),
                {
                    "t": tenant_id,
                    "sid": snap_row["id"],
                    "cid": change_id,
                    "rid": amb.req_id,
                    "rule": amb.rule_id,
                    "sev": amb.severity,
                    "passage": amb.passage,
                    "ss": amb.span_start,
                    "se": amb.span_end,
                    "q": amb.question,
                    "sug": amb.suggested_wording,
                },
            )

    matrix = sync_requirement_findings(
        conn,
        tenant_id=tenant_id,
        change_id=change_id,
        snapshot_id=UUID(str(snap_row["id"])),
        evidence_id=ev_id,
    )
    reevaluate_decisions_for_change(
        conn,
        tenant_id=tenant_id,
        change_id=change_id,
        trigger_source="manual",
    )

    _audit.record(
        conn,
        tenant_id=tenant_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action="requirements.refreshed",
        target_type="intent_snapshot",
        target_id=str(snap_row["id"]),
        outcome="success",
        trace_id=get_trace_id(),
        request_id=get_request_id(),
        evidence_ids=[ev_id],
        payload={
            "change_id": str(change_id),
            "version": int(snap_row["version"]),
            "created_new": created_new,
            "criteria_count": len(snap_row["requirements"] or []),
            "status": snap_row["status"],
        },
    )

    return get_change_requirements(conn, tenant_id=tenant_id, change_id=change_id, _matrix=matrix)


def get_change_requirements(
    conn: Connection,
    *,
    tenant_id: UUID,
    change_id: UUID,
    _matrix: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return the latest intent snapshot, clarification questions, and traceability summary."""
    change = _get_change_row(conn, change_id)
    snap = _get_latest_snapshot(conn, change_id)
    if snap is None:
        return {
            "change_id": str(change_id),
            "issue_key": change["source_external_id"],
            "snapshot": None,
            "clarifications": [],
            "traceability": None,
        }

    clars = (
        conn.execute(
            text(
                """
                SELECT id, snapshot_id, change_id, req_id, rule_id, severity,
                       passage, span_start, span_end, question, suggested_wording,
                       status, resolution_note, resolved_by, resolved_at, created_at
                FROM clarification_question
                WHERE snapshot_id = :sid
                ORDER BY req_id ASC, span_start ASC
                """
            ),
            {"sid": snap["id"]},
        )
        .mappings()
        .all()
    )
    matrix = (
        _matrix
        if _matrix is not None
        else compute_change_traceability(conn, tenant_id=tenant_id, change_id=change_id)
    )
    return {
        "change_id": str(change_id),
        "issue_key": change["source_external_id"],
        "snapshot": _serialize_snapshot(snap),
        "clarifications": [_serialize_clarification(dict(c)) for c in clars],
        "traceability": matrix,
    }


def confirm_intent_snapshot(
    conn: Connection,
    *,
    tenant_id: UUID,
    snapshot_id: UUID,
    actor_id: str,
    actor_type: str,
) -> dict[str, Any]:
    """Human confirmation of an intent snapshot."""
    snap = (
        conn.execute(
            text(
                """
                SELECT id, change_id, version, status
                FROM intent_snapshot
                WHERE id = :id
                """
            ),
            {"id": snapshot_id},
        )
        .mappings()
        .first()
    )
    if snap is None:
        raise ApiError(ErrorCode.NOT_FOUND, "Intent snapshot not found")

    now = datetime.now(UTC)
    updated = dict(
        conn.execute(
            text(
                """
                UPDATE intent_snapshot
                SET status = 'confirmed',
                    confirmed_by = :by,
                    confirmed_at = :now,
                    updated_at = :now
                WHERE id = :id
                RETURNING id, tenant_id, change_id, version, source_evidence_id,
                          source_version, normalized_text_hash, goal, non_goals,
                          constraints, requirements, criteria_diff, status,
                          confirmed_by, confirmed_at, created_by, created_at, updated_at
                """
            ),
            {"id": snapshot_id, "by": actor_id, "now": now},
        )
        .mappings()
        .one()
    )
    _audit.record(
        conn,
        tenant_id=tenant_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action="intent_snapshot.confirmed",
        target_type="intent_snapshot",
        target_id=str(snapshot_id),
        outcome="success",
        trace_id=get_trace_id(),
        request_id=get_request_id(),
        payload={"change_id": str(snap["change_id"]), "version": int(snap["version"])},
    )
    return _serialize_snapshot(updated)


def resolve_clarification(
    conn: Connection,
    *,
    tenant_id: UUID,
    clarification_id: UUID,
    status: str,
    note: str,
    actor_id: str,
    actor_type: str,
) -> dict[str, Any]:
    """Human resolution (`clarified` or `dismissed`) of an ambiguity clarification question."""
    from services.api.decisions import reevaluate_decisions_for_change

    if status not in ("clarified", "dismissed"):
        raise ApiError(
            ErrorCode.VALIDATION_ERROR,
            "status must be 'clarified' or 'dismissed'",
        )
    clean_note = note.strip()
    if not clean_note:
        raise ApiError(ErrorCode.VALIDATION_ERROR, "note/reason is required")

    row = (
        conn.execute(
            text(
                """
                SELECT cq.id, cq.snapshot_id, cq.change_id, cq.req_id, cq.rule_id,
                       s.source_evidence_id
                FROM clarification_question cq
                JOIN intent_snapshot s ON s.id = cq.snapshot_id AND s.tenant_id = cq.tenant_id
                WHERE cq.id = :id
                """
            ),
            {"id": clarification_id},
        )
        .mappings()
        .first()
    )
    if row is None:
        raise ApiError(ErrorCode.NOT_FOUND, "Clarification question not found")

    now = datetime.now(UTC)
    updated = dict(
        conn.execute(
            text(
                """
                UPDATE clarification_question
                SET status = :st,
                    resolution_note = :note,
                    resolved_by = :by,
                    resolved_at = :now,
                    updated_at = :now
                WHERE id = :id
                RETURNING id, snapshot_id, change_id, req_id, rule_id, severity,
                          passage, span_start, span_end, question, suggested_wording,
                          status, resolution_note, resolved_by, resolved_at, created_at
                """
            ),
            {"id": clarification_id, "st": status, "note": clean_note, "by": actor_id, "now": now},
        )
        .mappings()
        .one()
    )

    change_id = UUID(str(row["change_id"]))
    snapshot_id = UUID(str(row["snapshot_id"]))
    ev_id = UUID(str(row["source_evidence_id"])) if row.get("source_evidence_id") else None

    sync_requirement_findings(
        conn,
        tenant_id=tenant_id,
        change_id=change_id,
        snapshot_id=snapshot_id,
        evidence_id=ev_id,
    )
    reevaluate_decisions_for_change(
        conn,
        tenant_id=tenant_id,
        change_id=change_id,
        trigger_source="manual",
    )

    _audit.record(
        conn,
        tenant_id=tenant_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action=f"clarification.{status}",
        target_type="clarification_question",
        target_id=str(clarification_id),
        outcome="success",
        trace_id=get_trace_id(),
        request_id=get_request_id(),
        payload={
            "change_id": str(change_id),
            "req_id": row["req_id"],
            "rule_id": row["rule_id"],
            "status": status,
        },
    )
    return _serialize_clarification(updated)


def confirm_implementation_link(
    conn: Connection,
    *,
    tenant_id: UUID,
    change_id: UUID,
    req_id: str,
    target_key: str,
    evidence_file: str | None,
    line_start: int | None,
    line_end: int | None,
    actor_id: str,
    actor_type: str,
) -> dict[str, Any]:
    """Human confirmation of a code-to-requirement implementation link (audited, idempotent)."""
    from services.api.decisions import reevaluate_decisions_for_change

    _get_change_row(conn, change_id)
    req_upper = req_id.strip().upper()
    tk = target_key.strip()
    if not req_upper or not tk:
        raise ApiError(ErrorCode.VALIDATION_ERROR, "req_id and target_key are required")

    now = datetime.now(UTC)
    row = dict(
        conn.execute(
            text(
                """
                INSERT INTO requirement_trace_link (
                    tenant_id, change_id, req_id, target_type, target_key,
                    status, evidence_file, line_start, line_end,
                    confirmed_by, confirmed_at
                ) VALUES (
                    :t, :cid, :rid, 'code', :tk,
                    'confirmed', :ef, :ls, :le, :by, :now
                )
                ON CONFLICT (tenant_id, change_id, req_id, target_type, target_key)
                DO UPDATE SET
                    status = 'confirmed',
                    evidence_file = COALESCE(
                        EXCLUDED.evidence_file, requirement_trace_link.evidence_file
                    ),
                    line_start = COALESCE(EXCLUDED.line_start, requirement_trace_link.line_start),
                    line_end = COALESCE(EXCLUDED.line_end, requirement_trace_link.line_end),
                    confirmed_by = EXCLUDED.confirmed_by,
                    confirmed_at = EXCLUDED.confirmed_at,
                    updated_at = now()
                RETURNING id, change_id, req_id, target_type, target_key, status,
                          evidence_file, line_start, line_end, confirmed_by, confirmed_at
                """
            ),
            {
                "t": tenant_id,
                "cid": change_id,
                "rid": req_upper,
                "tk": tk,
                "ef": evidence_file,
                "ls": line_start,
                "le": line_end,
                "by": actor_id,
                "now": now,
            },
        )
        .mappings()
        .one()
    )

    snap = _get_latest_snapshot(conn, change_id)
    if snap is not None:
        ev_id = UUID(str(snap["source_evidence_id"])) if snap.get("source_evidence_id") else None
        sync_requirement_findings(
            conn,
            tenant_id=tenant_id,
            change_id=change_id,
            snapshot_id=UUID(str(snap["id"])),
            evidence_id=ev_id,
        )
    reevaluate_decisions_for_change(
        conn,
        tenant_id=tenant_id,
        change_id=change_id,
        trigger_source="manual",
    )

    _audit.record(
        conn,
        tenant_id=tenant_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action="trace_link.confirmed",
        target_type="requirement_trace_link",
        target_id=str(row["id"]),
        outcome="success",
        trace_id=get_trace_id(),
        request_id=get_request_id(),
        payload={"change_id": str(change_id), "req_id": req_upper, "target_key": tk},
    )

    matrix = compute_change_traceability(conn, tenant_id=tenant_id, change_id=change_id)
    return {
        "link": {
            "id": str(row["id"]),
            "change_id": str(row["change_id"]),
            "req_id": row["req_id"],
            "target_type": row["target_type"],
            "target_key": row["target_key"],
            "status": row["status"],
            "evidence_file": row.get("evidence_file"),
            "line_start": row.get("line_start"),
            "line_end": row.get("line_end"),
            "confirmed_by": row.get("confirmed_by"),
            "confirmed_at": row["confirmed_at"].isoformat() if row.get("confirmed_at") else None,
        },
        "traceability": matrix,
    }
