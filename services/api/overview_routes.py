"""Aggregated Change overview endpoint (`GET /v1/changes/{change_id}/overview`, Step 8).

Returns a compact, size-bounded (< 500 KB) summary of all panel sections in a single round trip.
Detail sections can still be fetched lazily via their dedicated endpoints.
"""

import json
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, Query
from sqlalchemy import text
from sqlalchemy.engine import Engine

from services.api.auth import ForgeAuth, get_db_engine
from services.api.db import tenant_transaction
from services.api.decisions import compute_readiness, get_decision_detail
from services.api.errors import ApiError, ErrorCode
from services.api.requirements_service import get_change_requirements
from services.api.risk_service import get_change_set_review_priority, sync_and_get_risk_radar
from services.api.sync_service import get_sync_status

router = APIRouter(tags=["overview"])

MAX_OVERVIEW_BYTES = 480_000  # strictly under 500 KB payload cap


@router.get("/v1/changes/{change_id}/overview")
def get_change_overview(
    change_id: UUID,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
    top_limit: Annotated[int, Query(ge=1, le=20)] = 5,
) -> dict[str, Any]:
    """Return an aggregated, size-bounded summary of every section for a Change."""
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        chg = (
            conn.execute(
                text(
                    "SELECT id, source_type, source_external_id, source_verified, title, "
                    "status, version, sync_status, last_verified_at, created_at, updated_at "
                    "FROM change WHERE id = :cid"
                ),
                {"cid": change_id},
            )
            .mappings()
            .first()
        )
        if chg is None:
            raise ApiError(ErrorCode.NOT_FOUND, "Change not found")

        # 1. Sync health (scoped to this Change).
        sync_status = get_sync_status(conn, change_id=change_id)

        # 2. Evidence summary (top N + counts).
        ev_rows = (
            conn.execute(
                text(
                    """
                    SELECT e.id, e.source_type, e.source_external_id, e.source_version,
                           e.evidence_type, e.sync_status, e.observed_at,
                           (e.source_type LIKE 'sample_%' OR e.excerpt LIKE '%[SAMPLE]%'
                            OR e.excerpt LIKE '%[SEEDED%') AS is_sample
                    FROM evidence e
                    JOIN change_evidence ce
                      ON ce.evidence_id = e.id AND ce.tenant_id = e.tenant_id
                    WHERE ce.change_id = :cid AND e.valid_until IS NULL
                    ORDER BY e.observed_at DESC
                    LIMIT :lim
                    """
                ),
                {"cid": change_id, "lim": top_limit},
            )
            .mappings()
            .all()
        )
        ev_total = int(
            conn.execute(
                text(
                    """
                    SELECT COUNT(*) FROM evidence e
                    JOIN change_evidence ce
                      ON ce.evidence_id = e.id AND ce.tenant_id = e.tenant_id
                    WHERE ce.change_id = :cid AND e.valid_until IS NULL
                    """
                ),
                {"cid": change_id},
            ).scalar_one()
        )

        # 3. Coordination summary (executions + leases + denied attempts).
        leases = (
            conn.execute(
                text(
                    """
                    SELECT l.id, l.repo, l.resource_path, l.status, l.fencing_token,
                           l.expires_at, a.name AS agent_name
                    FROM lease l
                    JOIN agent_execution ae ON ae.id = l.owner_execution_id
                    JOIN agent a ON a.id = ae.agent_id
                    WHERE l.change_id = :cid
                    ORDER BY l.acquired_at DESC
                    LIMIT :lim
                    """
                ),
                {"cid": change_id, "lim": top_limit},
            )
            .mappings()
            .all()
        )
        denied_count = int(
            conn.execute(
                text(
                    "SELECT COUNT(*) FROM policy_decision "
                    "WHERE change_id = :cid AND decision = 'deny'"
                ),
                {"cid": change_id},
            ).scalar_one()
        )

        # 4. Current decision summary.
        dec_id = conn.execute(
            text(
                "SELECT id FROM decision WHERE change_id = :cid AND status = 'current' "
                "ORDER BY version DESC LIMIT 1"
            ),
            {"cid": change_id},
        ).scalar_one_or_none()
        current_decision = (
            get_decision_detail(conn, UUID(str(dec_id))) if dec_id is not None else None
        )

        # 5. Releases summary.
        rel_ids = (
            conn.execute(
                text(
                    "SELECT id FROM release WHERE change_id = :cid ORDER BY created_at DESC LIMIT 3"
                ),
                {"cid": change_id},
            )
            .scalars()
            .all()
        )
        releases = [
            compute_readiness(conn, tenant_id=ctx.tenant_id, release_id=UUID(str(rid)))
            for rid in rel_ids
        ]

        # 6. Dependency impact summary.
        imp_row = (
            conn.execute(
                text(
                    "SELECT head_snapshot_id, base_snapshot_id, computed_at, summary "
                    "FROM change_impact WHERE change_id = :cid "
                    "ORDER BY computed_at DESC LIMIT 1"
                ),
                {"cid": change_id},
            )
            .mappings()
            .first()
        )
        impact_summary: dict[str, Any] | None = None
        if imp_row is not None:
            s = dict(imp_row["summary"] or {})
            br = s.get("blast_radius") or {}
            hd = s.get("hidden_dependencies") or {}
            av = s.get("violations") or {}
            hidden_list = (
                hd.get("discovered_not_declared", []) if isinstance(hd, dict) else list(hd)
            )
            new_viols = av.get("new_violations", []) if isinstance(av, dict) else list(av)
            impact_summary = {
                "head_commit": s.get("head_commit"),
                "base_commit": s.get("base_commit"),
                "computed_at": imp_row["computed_at"].isoformat(),
                "counts": br.get("counts", {}),
                "affected_component_count": len(br.get("affected_components") or []),
                "hidden_dependency_count": len(hidden_list),
                "new_violation_count": len(new_viols),
            }

        # 7. Requirements & traceability summary.
        req_data = get_change_requirements(conn, tenant_id=ctx.tenant_id, change_id=change_id)
        snap = req_data.get("snapshot")
        trace = req_data.get("traceability")
        req_summary = {
            "snapshot_version": snap["version"] if snap else None,
            "snapshot_status": snap["status"] if snap else None,
            "counts": (trace or {}).get("counts", {}),
            "open_clarifications": sum(
                1 for c in req_data.get("clarifications", []) if c.get("status") == "open"
            ),
            "orphan_count": len((trace or {}).get("orphan_changes") or []),
        }

        # 8. Risk radar, review priority & lessons summaries.
        risk_radar = sync_and_get_risk_radar(conn, tenant_id=ctx.tenant_id, change_id=change_id)
        rev_prio = get_change_set_review_priority(
            conn, tenant_id=ctx.tenant_id, change_id=change_id
        )

        # 9. Recent audit events (top N).
        audit_rows = (
            conn.execute(
                text(
                    """
                    SELECT id, seq, action, outcome, trace_id, created_at,
                           COALESCE((payload->>'sample')::boolean, false) AS is_sample
                    FROM audit_event
                    WHERE target_id = :cid_str OR payload->>'change_id' = :cid_str
                    ORDER BY seq DESC
                    LIMIT :lim
                    """
                ),
                {"cid_str": str(change_id), "lim": top_limit},
            )
            .mappings()
            .all()
        )

        # Sample presence indicator for this Change.
        has_sample = bool(
            conn.execute(
                text(
                    "SELECT 1 FROM intent_snapshot "
                    "WHERE change_id = :cid AND created_by = 'sample-loader' LIMIT 1"
                ),
                {"cid": change_id},
            ).scalar_one_or_none()
        )

    payload: dict[str, Any] = {
        "change": {
            "id": str(chg["id"]),
            "source_type": chg["source_type"],
            "source_external_id": chg["source_external_id"],
            "source_verified": bool(chg["source_verified"]),
            "title": chg["title"],
            "status": chg["status"],
            "sync_status": str(chg["sync_status"]),
            "is_sample": bool(chg["title"] and "[SAMPLE]" in str(chg["title"])),
        },
        "has_sample_data": has_sample,
        "sync_status": sync_status.model_dump(mode="json"),
        "evidence": {
            "total": ev_total,
            "items": [
                {
                    "id": str(r["id"]),
                    "source_type": r["source_type"],
                    "source_external_id": r["source_external_id"],
                    "source_version": r["source_version"],
                    "evidence_type": str(r["evidence_type"]),
                    "sync_status": str(r["sync_status"]),
                    "observed_at": r["observed_at"].isoformat(),
                    "is_sample": bool(r["is_sample"]),
                }
                for r in ev_rows
            ],
        },
        "coordination": {
            "denied_attempts": denied_count,
            "leases": [
                {
                    "id": str(r["id"]),
                    "repo": r["repo"],
                    "resource_path": r["resource_path"],
                    "status": str(r["status"]),
                    "fencing_token": int(r["fencing_token"]),
                    "expires_at": r["expires_at"].isoformat(),
                    "agent_name": r["agent_name"],
                    "is_sample": "[SAMPLE]" in str(r["agent_name"]),
                }
                for r in leases
            ],
        },
        "decision": current_decision,
        "releases": releases,
        "impact": impact_summary,
        "requirements": req_summary,
        "risk_radar": {
            "counts": risk_radar["counts"],
            "sample_counts": risk_radar["sample_counts"],
            "include_sample": risk_radar["include_sample"],
            "latest_prediction_band": (
                risk_radar["latest_prediction"]["risk_band"]
                if risk_radar.get("latest_prediction")
                else None
            ),
            "pending_lessons": sum(
                1 for c in risk_radar.get("lesson_candidates", []) if c["status"] == "pending"
            ),
            "active_lessons": len(risk_radar.get("memory_records", [])),
        },
        "review_priority": {
            "subject": "change_set",
            "area_count": len(rev_prio.get("areas", [])),
            "high_priority_count": sum(
                1 for a in rev_prio.get("areas", []) if a["priority_band"] == "high"
            ),
        },
        "recent_audit": [
            {
                "id": str(r["id"]),
                "seq": int(r["seq"]),
                "action": r["action"],
                "outcome": r["outcome"],
                "trace_id": r["trace_id"],
                "created_at": r["created_at"].isoformat(),
                "is_sample": bool(r["is_sample"]),
            }
            for r in audit_rows
        ],
    }

    encoded_size = len(json.dumps(payload, ensure_ascii=False).encode("utf-8"))
    if encoded_size > MAX_OVERVIEW_BYTES:
        # Trim lists to strictly stay under 500 KB.
        payload["releases"] = payload["releases"][:1]
        payload["evidence"]["items"] = payload["evidence"]["items"][:3]
        payload["recent_audit"] = payload["recent_audit"][:3]
        payload["truncated"] = True
    else:
        payload["truncated"] = False

    return payload
