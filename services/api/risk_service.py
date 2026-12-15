"""Outcomes, calibration, risk radar, lessons, review priority, and debt propagation service."""

import hashlib
import json
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from odin_calibration import evaluate_calibration, generate_lesson_candidates
from odin_evidence.audit import AuditWriter
from odin_risk import (
    POLICY_VERSION,
    compute_debt_propagation,
    derive_evidence_confidence,
    predict_release_risk,
    rank_change_set_review_priority,
)
from sqlalchemy import text
from sqlalchemy.engine import Connection

from services.api.errors import ApiError, ErrorCode
from services.api.log import get_request_id, get_trace_id

_audit = AuditWriter()


def _fp(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:40]


def record_release_prediction(
    conn: Connection,
    *,
    tenant_id: UUID,
    release_id: UUID,
    change_id: UUID,
    is_seeded: bool = False,
) -> dict[str, Any]:
    """Gather deterministic features and insert an immutable `release_prediction` row."""
    # 1. Decision validity.
    dec_val = conn.execute(
        text(
            """
            SELECT dv.validity
            FROM decision d
            JOIN LATERAL (
                SELECT validity FROM decision_validity
                WHERE decision_id = d.id ORDER BY computed_at DESC LIMIT 1
            ) dv ON true
            WHERE d.change_id = :cid AND d.status = 'current'
            ORDER BY d.version DESC LIMIT 1
            """
        ),
        {"cid": change_id},
    ).scalar_one_or_none()

    # 2. Evidence counts & freshness.
    ev_rows = (
        conn.execute(
            text(
                """
                SELECT e.id, e.sync_status
                FROM evidence e
                JOIN change_evidence ce ON ce.evidence_id = e.id AND ce.tenant_id = e.tenant_id
                WHERE ce.change_id = :cid AND e.valid_until IS NULL
                """
            ),
            {"cid": change_id},
        )
        .mappings()
        .all()
    )
    stale_ev = sum(1 for r in ev_rows if str(r["sync_status"]) != "fresh")
    ev_ids = [str(r["id"]) for r in ev_rows]

    # 3. Findings (architecture, requirements).
    f_rows = (
        conn.execute(
            text(
                "SELECT id, rule_id, severity FROM finding "
                "WHERE change_id = :cid AND status = 'open'"
            ),
            {"cid": change_id},
        )
        .mappings()
        .all()
    )
    finding_ids = [str(r["id"]) for r in f_rows]
    untested = sum(1 for r in f_rows if r["rule_id"] == "requirement_untested")
    ambiguous = sum(1 for r in f_rows if r["rule_id"] == "requirement_ambiguous")

    # 4. Graph impact summary.
    imp = (
        conn.execute(
            text(
                "SELECT head_snapshot_id, summary FROM change_impact "
                "WHERE change_id = :cid ORDER BY computed_at DESC LIMIT 1"
            ),
            {"cid": change_id},
        )
        .mappings()
        .first()
    )
    hidden_deps = 0
    new_viols = 0
    changed_syms = 0
    max_in_deg = 0
    if imp is not None:
        s = dict(imp["summary"] or {})
        hd = s.get("hidden_dependencies") or {}
        av = s.get("violations") or {}
        br = s.get("blast_radius") or {}
        hidden_deps = len(hd.get("discovered_not_declared") or []) if isinstance(hd, dict) else 0
        new_viols = len(av.get("new_violations") or []) if isinstance(av, dict) else 0
        max_in_deg = int((br.get("counts") or {}).get("total_impacted") or 0)
        cn = conn.execute(
            text("SELECT changed_nodes FROM graph_snapshot WHERE id = :sid"),
            {"sid": imp["head_snapshot_id"]},
        ).scalar_one_or_none()
        changed_syms = len(cn or []) if isinstance(cn, list) else 0

    # 5. Rollback analysis on release.
    rel = (
        conn.execute(
            text("SELECT rollback_analysis, version_label FROM release WHERE id = :rid"),
            {"rid": release_id},
        )
        .mappings()
        .first()
    )
    rb = dict((rel["rollback_analysis"] if rel else None) or {})
    irrev = int(rb.get("irreversible_count") or 0)
    rb_approved = bool(
        conn.execute(
            text(
                "SELECT 1 FROM approval_request "
                "WHERE release_id = :rid AND approval_type = 'rollback_exception' "
                "AND status = 'approved' LIMIT 1"
            ),
            {"rid": release_id},
        ).scalar_one_or_none()
    )
    seeded_flag = is_seeded or bool(
        rel and ("[SEEDED" in str(rel["version_label"]) or "[SAMPLE]" in str(rel["version_label"]))
    )

    features = {
        "decision_validity": str(dec_val) if dec_val is not None else None,
        "evidence_count": len(ev_rows),
        "stale_evidence_count": stale_ev,
        "changed_symbol_count": changed_syms,
        "max_changed_in_degree": max_in_deg,
        "hidden_dependency_count": hidden_deps,
        "new_rule_violation_count": new_viols,
        "untested_criteria_count": untested,
        "ambiguous_criteria_count": ambiguous,
        "irreversible_rollback_count": irrev,
        "rollback_exception_approved": rb_approved,
        "evidence_ids": ev_ids[:10],
        "finding_ids": finding_ids[:10],
    }

    pred = predict_release_risk(features, policy_version=POLICY_VERSION)
    row = dict(
        conn.execute(
            text(
                """
                INSERT INTO release_prediction (
                    tenant_id, release_id, change_id, policy_version, risk_band, label,
                    missing_inputs, feature_snapshot, contributing_factors, is_seeded
                ) VALUES (
                    :t, :rid, :cid, :pv, :band, :lbl,
                    CAST(:miss AS jsonb), CAST(:feat AS jsonb), CAST(:fac AS jsonb), :seeded
                )
                RETURNING id, release_id, change_id, policy_version, risk_band, label,
                          missing_inputs, feature_snapshot, contributing_factors,
                          is_seeded, created_at
                """
            ),
            {
                "t": tenant_id,
                "rid": release_id,
                "cid": change_id,
                "pv": pred.policy_version,
                "band": pred.risk_band,
                "lbl": pred.label,
                "miss": json.dumps(pred.missing_inputs),
                "feat": json.dumps(pred.feature_snapshot),
                "fac": json.dumps([f.model_dump() for f in pred.contributing_factors]),
                "seeded": seeded_flag,
            },
        )
        .mappings()
        .one()
    )
    return _serialize_prediction(row)


def _serialize_prediction(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(row["id"]),
        "release_id": str(row["release_id"]),
        "change_id": str(row["change_id"]),
        "policy_version": row["policy_version"],
        "risk_band": row["risk_band"],
        "label": row["label"],
        "missing_inputs": list(row["missing_inputs"] or []),
        "feature_snapshot": dict(row["feature_snapshot"] or {}),
        "contributing_factors": list(row["contributing_factors"] or []),
        "is_seeded": bool(row["is_seeded"]),
        "is_sample": bool(row["is_seeded"]),
        "created_at": row["created_at"].isoformat(),
    }


def _serialize_outcome(row: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": str(row["id"]),
        "release_id": str(row["release_id"]),
        "change_id": str(row["change_id"]),
        "outcome_type": row["outcome_type"],
        "severity": row["severity"],
        "jira_key": row.get("jira_key"),
        "occurred_at": row["occurred_at"].isoformat(),
        "notes": {"untrusted_content": True, "value": row["notes"]},
        "source": row["source"],
        "status": row["status"],
        "reported_by": row["reported_by"],
        "reported_at": row["reported_at"].isoformat(),
        "verified_by": row.get("verified_by"),
        "verified_at": row["verified_at"].isoformat() if row.get("verified_at") else None,
        "supersedes_id": str(row["supersedes_id"]) if row.get("supersedes_id") else None,
        "is_seeded": bool(row["is_seeded"]),
        "is_sample": bool(row["is_seeded"]),
    }


def report_release_outcome(
    conn: Connection,
    *,
    tenant_id: UUID,
    release_id: UUID,
    outcome_type: str,
    severity: str,
    occurred_at: datetime,
    notes: str,
    jira_key: str | None,
    supersedes_id: UUID | None,
    actor_id: str,
    actor_type: str,
    is_seeded: bool = False,
) -> dict[str, Any]:
    rel = (
        conn.execute(
            text("SELECT id, change_id, version_label FROM release WHERE id = :rid"),
            {"rid": release_id},
        )
        .mappings()
        .first()
    )
    if rel is None:
        raise ApiError(ErrorCode.NOT_FOUND, "Release not found")

    if supersedes_id is not None:
        conn.execute(
            text(
                "UPDATE release_outcome SET status = 'superseded', updated_at = now() "
                "WHERE id = :sid AND release_id = :rid"
            ),
            {"sid": supersedes_id, "rid": release_id},
        )

    seeded_flag = is_seeded or (
        "[SEEDED" in str(rel["version_label"]) or "[SAMPLE]" in str(rel["version_label"])
    )
    row = dict(
        conn.execute(
            text(
                """
                INSERT INTO release_outcome (
                    tenant_id, release_id, change_id, outcome_type, severity, jira_key,
                    occurred_at, notes, source, status, reported_by, supersedes_id, is_seeded
                ) VALUES (
                    :t, :rid, :cid, :ot, :sev, :jk,
                    :occ, :notes, 'human_reported', 'reported', :by, :sup, :seeded
                )
                RETURNING id, release_id, change_id, outcome_type, severity, jira_key,
                          occurred_at, notes, source, status, reported_by, reported_at,
                          verified_by, verified_at, supersedes_id, is_seeded
                """
            ),
            {
                "t": tenant_id,
                "rid": release_id,
                "cid": rel["change_id"],
                "ot": outcome_type,
                "sev": severity,
                "jk": jira_key,
                "occ": occurred_at,
                "notes": notes[:2000],
                "by": actor_id,
                "sup": supersedes_id,
                "seeded": seeded_flag,
            },
        )
        .mappings()
        .one()
    )
    _audit.record(
        conn,
        tenant_id=tenant_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action="outcome.reported",
        target_type="release_outcome",
        target_id=str(row["id"]),
        outcome="success",
        trace_id=get_trace_id(),
        request_id=get_request_id(),
        payload={
            "release_id": str(release_id),
            "outcome_type": outcome_type,
            "severity": severity,
            "seeded": seeded_flag,
            "sample": seeded_flag,
        },
    )
    return _serialize_outcome(row)


def verify_release_outcome(
    conn: Connection,
    *,
    tenant_id: UUID,
    outcome_id: UUID,
    actor_id: str,
    actor_type: str,
    cooloff_seconds: int = 300,
) -> dict[str, Any]:
    """Human verification of a reported outcome (requires different human OR cool-off)."""
    row = (
        conn.execute(
            text(
                """
                SELECT id, release_id, change_id, outcome_type, severity, jira_key,
                       occurred_at, notes, source, status, reported_by, reported_at,
                       verified_by, verified_at, supersedes_id, is_seeded
                FROM release_outcome WHERE id = :oid
                """
            ),
            {"oid": outcome_id},
        )
        .mappings()
        .first()
    )
    if row is None:
        raise ApiError(ErrorCode.NOT_FOUND, "Outcome not found")
    if row["status"] == "superseded":
        raise ApiError(ErrorCode.VALIDATION_ERROR, "Cannot verify a superseded outcome")

    now = datetime.now(UTC)
    if row["reported_by"] == actor_id:
        elapsed = (now - row["reported_at"]).total_seconds()
        if elapsed < cooloff_seconds:
            remaining = int(cooloff_seconds - elapsed)
            raise ApiError(
                ErrorCode.PERMISSION_DENIED,
                f"Outcome must be verified by a different human, or wait {remaining}s cool-off",
            )

    updated = dict(
        conn.execute(
            text(
                """
                UPDATE release_outcome
                SET status = 'verified', verified_by = :by, verified_at = :now, updated_at = :now
                WHERE id = :oid
                RETURNING id, release_id, change_id, outcome_type, severity, jira_key,
                          occurred_at, notes, source, status, reported_by, reported_at,
                          verified_by, verified_at, supersedes_id, is_seeded
                """
            ),
            {"oid": outcome_id, "by": actor_id, "now": now},
        )
        .mappings()
        .one()
    )

    # Link to latest prediction created STRICTLY BEFORE occurred_at and generate lesson candidates.
    earlier_pred = (
        conn.execute(
            text(
                """
                SELECT id, risk_band, contributing_factors
                FROM release_prediction
                WHERE release_id = :rid AND created_at < :occ
                ORDER BY created_at DESC LIMIT 1
                """
            ),
            {"rid": updated["release_id"], "occ": updated["occurred_at"]},
        )
        .mappings()
        .first()
    )

    candidates_created: list[dict[str, Any]] = []
    if earlier_pred is not None:
        cands = generate_lesson_candidates(
            predicted_band=str(earlier_pred["risk_band"]),
            outcome_type=str(updated["outcome_type"]),
            factors=list(earlier_pred["contributing_factors"] or []),
        )
        for cand in cands:
            c_row = dict(
                conn.execute(
                    text(
                        """
                        INSERT INTO lesson_candidate (
                            tenant_id, change_id, release_id, outcome_id, prediction_id,
                            record_type, title, body, status, is_seeded
                        ) VALUES (
                            :t, :cid, :rid, :oid, :pid,
                            :rt, :title, :body, 'pending', :seeded
                        )
                        RETURNING id, change_id, release_id, outcome_id, prediction_id,
                                  component, rule_id, record_type, title, body, status,
                                  is_seeded, created_at
                        """
                    ),
                    {
                        "t": tenant_id,
                        "cid": updated["change_id"],
                        "rid": updated["release_id"],
                        "oid": updated["id"],
                        "pid": earlier_pred["id"],
                        "rt": cand["record_type"],
                        "title": cand["title"],
                        "body": cand["body"],
                        "seeded": bool(updated["is_seeded"]),
                    },
                )
                .mappings()
                .one()
            )
            candidates_created.append(
                {
                    "id": str(c_row["id"]),
                    "record_type": c_row["record_type"],
                    "title": c_row["title"],
                    "body": c_row["body"],
                    "status": c_row["status"],
                    "is_seeded": bool(c_row["is_seeded"]),
                    "is_sample": bool(c_row["is_seeded"]),
                }
            )

    _audit.record(
        conn,
        tenant_id=tenant_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action="outcome.verified",
        target_type="release_outcome",
        target_id=str(outcome_id),
        outcome="success",
        trace_id=get_trace_id(),
        request_id=get_request_id(),
        payload={
            "release_id": str(updated["release_id"]),
            "outcome_type": updated["outcome_type"],
            "lesson_candidates_created": len(candidates_created),
            "seeded": bool(updated["is_seeded"]),
            "sample": bool(updated["is_seeded"]),
        },
    )
    return {
        "outcome": _serialize_outcome(updated),
        "lesson_candidates_created": candidates_created,
    }


def get_calibration_report(
    conn: Connection,
    *,
    min_calibration_n: int = 10,
    include_seeded: bool = False,
) -> dict[str, Any]:
    """Compute time-ordered categorical calibration across stored predictions and outcomes."""
    rows = (
        conn.execute(
            text(
                """
                SELECT rp.policy_version, rp.risk_band, rp.created_at AS prediction_created_at,
                       ro.outcome_type, ro.status AS outcome_status,
                       ro.occurred_at AS outcome_occurred_at,
                       (rp.is_seeded OR ro.is_seeded) AS is_seeded
                FROM release_outcome ro
                JOIN LATERAL (
                    SELECT policy_version, risk_band, created_at, is_seeded
                    FROM release_prediction
                    WHERE release_id = ro.release_id
                    ORDER BY created_at DESC LIMIT 1
                ) rp ON true
                WHERE ro.status <> 'superseded'
                ORDER BY ro.occurred_at ASC
                """
            )
        )
        .mappings()
        .all()
    )
    return evaluate_calibration(
        [dict(r) for r in rows],
        min_calibration_n=min_calibration_n,
        include_seeded=include_seeded,
    )


def sync_and_get_risk_radar(
    conn: Connection,
    *,
    tenant_id: UUID,
    change_id: UUID | None = None,
    component: str | None = None,
    release_id: UUID | None = None,
    include_sample: bool = False,
) -> dict[str, Any]:
    """Reopen expired acceptances, normalize risk items, and return separate dimensions."""
    now = datetime.now(UTC)
    # 1. Reopen any expired accepted-risk items.
    conn.execute(
        text(
            """
            UPDATE risk_item
            SET status = 'open', updated_at = :now
            WHERE status = 'accepted'
              AND accepted_expires_at IS NOT NULL
              AND accepted_expires_at <= :now
            """
        ),
        {"now": now},
    )

    # 2. If scoped to a Change, normalize & upsert current risk items from all sources.
    if change_id is not None:
        _sync_risk_items_for_change(conn, tenant_id=tenant_id, change_id=change_id)

    where_clauses = ["1=1"]
    params: dict[str, Any] = {}
    if change_id is not None:
        where_clauses.append("change_id = :cid")
        params["cid"] = change_id
    if component is not None:
        where_clauses.append("component = :comp")
        params["comp"] = component
    if release_id is not None:
        where_clauses.append("release_id = :rid")
        params["rid"] = release_id

    rows = (
        conn.execute(
            text(
                f"""
                SELECT id, change_id, release_id, component, fingerprint, shared_cause_group,
                       source_kind, source_ref_id, title, severity, likelihood_band,
                       evidence_confidence, freshness, owner, mitigation_note, status,
                       accepted_by, accepted_at, accepted_rationale, accepted_expires_at,
                       is_seeded, created_at
                FROM risk_item
                WHERE {" AND ".join(where_clauses)}
                ORDER BY
                    CASE status WHEN 'open' THEN 0 WHEN 'accepted' THEN 1 ELSE 2 END,
                    CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1
                                  WHEN 'medium' THEN 2 ELSE 3 END,
                    created_at DESC
                LIMIT 100
                """  # noqa: S608
            ),
            params,
        )
        .mappings()
        .all()
    )

    items = [
        {
            "id": str(r["id"]),
            "change_id": str(r["change_id"]),
            "release_id": str(r["release_id"]) if r.get("release_id") else None,
            "component": r.get("component"),
            "fingerprint": r["fingerprint"],
            "shared_cause_group": r["shared_cause_group"],
            "source_kind": r["source_kind"],
            "title": r["title"],
            "severity": r["severity"],
            "likelihood_band": r["likelihood_band"],
            "evidence_confidence": r["evidence_confidence"],
            "freshness": r["freshness"],
            "owner": r.get("owner"),
            "age_seconds": max(0, int((now - r["created_at"]).total_seconds())),
            "mitigation_note": r.get("mitigation_note"),
            "status": r["status"],
            "accepted_by": r.get("accepted_by"),
            "accepted_rationale": r.get("accepted_rationale"),
            "accepted_expires_at": (
                r["accepted_expires_at"].isoformat() if r.get("accepted_expires_at") else None
            ),
            "is_seeded": bool(r["is_seeded"]),
            "is_sample": bool(r["is_seeded"]),
        }
        for r in rows
    ]
    real_items = [i for i in items if not i["is_seeded"]]
    sample_items = [i for i in items if i["is_seeded"]]
    returned_items = items if include_sample else real_items

    latest_pred = None
    outcomes: list[dict[str, Any]] = []
    candidates: list[dict[str, Any]] = []
    lessons: list[dict[str, Any]] = []
    if change_id is not None:
        if include_sample:
            p_row = (
                conn.execute(
                    text(
                        """
                        SELECT id, release_id, change_id, policy_version, risk_band, label,
                               missing_inputs, feature_snapshot, contributing_factors,
                               is_seeded, created_at
                        FROM release_prediction WHERE change_id = :cid
                        ORDER BY created_at DESC LIMIT 1
                        """
                    ),
                    {"cid": change_id},
                )
                .mappings()
                .first()
            )
            o_rows = (
                conn.execute(
                    text(
                        """
                        SELECT id, release_id, change_id, outcome_type, severity, jira_key,
                               occurred_at, notes, source, status, reported_by, reported_at,
                               verified_by, verified_at, supersedes_id, is_seeded
                        FROM release_outcome WHERE change_id = :cid
                        ORDER BY occurred_at DESC LIMIT 20
                        """
                    ),
                    {"cid": change_id},
                )
                .mappings()
                .all()
            )
            c_rows = (
                conn.execute(
                    text(
                        """
                        SELECT id, change_id, release_id, outcome_id, prediction_id,
                               component, rule_id, record_type, title, body, status,
                               approved_by, approved_at, is_seeded, created_at
                        FROM lesson_candidate WHERE change_id = :cid
                        ORDER BY created_at DESC LIMIT 20
                        """
                    ),
                    {"cid": change_id},
                )
                .mappings()
                .all()
            )
            m_rows = (
                conn.execute(
                    text(
                        """
                        SELECT id, component, rule_id, record_type, title, body, provenance,
                               source_links, supersedes_id, status, approved_by, approved_at,
                               is_seeded
                        FROM memory_record
                        WHERE change_id = :cid OR status = 'active'
                        ORDER BY approved_at DESC LIMIT 20
                        """
                    ),
                    {"cid": change_id},
                )
                .mappings()
                .all()
            )
        else:
            p_row = (
                conn.execute(
                    text(
                        """
                        SELECT id, release_id, change_id, policy_version, risk_band, label,
                               missing_inputs, feature_snapshot, contributing_factors,
                               is_seeded, created_at
                        FROM release_prediction
                        WHERE change_id = :cid AND is_seeded = false
                        ORDER BY created_at DESC LIMIT 1
                        """
                    ),
                    {"cid": change_id},
                )
                .mappings()
                .first()
            )
            o_rows = (
                conn.execute(
                    text(
                        """
                        SELECT id, release_id, change_id, outcome_type, severity, jira_key,
                               occurred_at, notes, source, status, reported_by, reported_at,
                               verified_by, verified_at, supersedes_id, is_seeded
                        FROM release_outcome
                        WHERE change_id = :cid AND is_seeded = false
                        ORDER BY occurred_at DESC LIMIT 20
                        """
                    ),
                    {"cid": change_id},
                )
                .mappings()
                .all()
            )
            c_rows = (
                conn.execute(
                    text(
                        """
                        SELECT id, change_id, release_id, outcome_id, prediction_id,
                               component, rule_id, record_type, title, body, status,
                               approved_by, approved_at, is_seeded, created_at
                        FROM lesson_candidate
                        WHERE change_id = :cid AND is_seeded = false
                        ORDER BY created_at DESC LIMIT 20
                        """
                    ),
                    {"cid": change_id},
                )
                .mappings()
                .all()
            )
            m_rows = (
                conn.execute(
                    text(
                        """
                        SELECT id, component, rule_id, record_type, title, body, provenance,
                               source_links, supersedes_id, status, approved_by, approved_at,
                               is_seeded
                        FROM memory_record
                        WHERE (change_id = :cid OR status = 'active') AND is_seeded = false
                        ORDER BY approved_at DESC LIMIT 20
                        """
                    ),
                    {"cid": change_id},
                )
                .mappings()
                .all()
            )

        if p_row is not None:
            latest_pred = _serialize_prediction(dict(p_row))
        outcomes = [_serialize_outcome(dict(o)) for o in o_rows]
        candidates = [
            {
                "id": str(c["id"]),
                "record_type": c["record_type"],
                "title": c["title"],
                "body": c["body"],
                "status": c["status"],
                "approved_by": c.get("approved_by"),
                "is_seeded": bool(c["is_seeded"]),
                "is_sample": bool(c["is_seeded"]),
            }
            for c in c_rows
        ]
        lessons = [
            {
                "id": str(m["id"]),
                "component": m.get("component"),
                "rule_id": m.get("rule_id"),
                "record_type": m["record_type"],
                "title": m["title"],
                "body": m["body"],
                "status": m["status"],
                "approved_by": m["approved_by"],
                "approved_at": m["approved_at"].isoformat(),
                "is_seeded": bool(m["is_seeded"]),
                "is_sample": bool(m["is_seeded"]),
            }
            for m in m_rows
        ]

    # Note: deliberately NO combined numeric score field anywhere!
    return {
        "include_sample": include_sample,
        "items": returned_items,
        "counts": {
            "open": sum(1 for i in real_items if i["status"] == "open"),
            "accepted": sum(1 for i in real_items if i["status"] == "accepted"),
            "high_or_critical": sum(
                1
                for i in real_items
                if i["status"] == "open" and i["severity"] in ("high", "critical")
            ),
        },
        "sample_counts": {
            "label": "demo/sample items (excluded by default)",
            "total": len(sample_items),
            "open": sum(1 for i in sample_items if i["status"] == "open"),
            "accepted": sum(1 for i in sample_items if i["status"] == "accepted"),
            "high_or_critical": sum(
                1
                for i in sample_items
                if i["status"] == "open" and i["severity"] in ("high", "critical")
            ),
        },
        "latest_prediction": latest_pred,
        "outcomes": outcomes,
        "lesson_candidates": candidates,
        "memory_records": lessons,
    }


def _sync_risk_items_for_change(conn: Connection, *, tenant_id: UUID, change_id: UUID) -> None:
    """Normalize findings, stale evidence, irreversible rollback, and reassessment tasks."""

    def _upsert(
        *,
        fingerprint: str,
        shared_cause: str,
        source_kind: str,
        source_ref: str | None,
        title: str,
        severity: str,
        likelihood_band: str,
        evidence_confidence: str,
        freshness: str,
        component: str | None = None,
        release_id: UUID | None = None,
        owner: str | None = None,
        is_seeded: bool = False,
    ) -> None:
        conn.execute(
            text(
                """
                INSERT INTO risk_item (
                    tenant_id, change_id, release_id, component, fingerprint,
                    shared_cause_group, source_kind, source_ref_id, title, severity,
                    likelihood_band, evidence_confidence, freshness, owner, is_seeded
                ) VALUES (
                    :t, :cid, :rid, :comp, :fp, :scg, :sk, :sref, :title, :sev,
                    :lb, :ec, :fr, :own, :seeded
                )
                ON CONFLICT (tenant_id, change_id, fingerprint)
                DO UPDATE SET
                    title = EXCLUDED.title,
                    severity = EXCLUDED.severity,
                    freshness = EXCLUDED.freshness,
                    evidence_confidence = EXCLUDED.evidence_confidence,
                    is_seeded = EXCLUDED.is_seeded,
                    updated_at = now()
                """
            ),
            {
                "t": tenant_id,
                "cid": change_id,
                "rid": release_id,
                "comp": component,
                "fp": fingerprint,
                "scg": shared_cause,
                "sk": source_kind,
                "sref": source_ref,
                "title": title,
                "sev": severity,
                "lb": likelihood_band,
                "ec": evidence_confidence,
                "fr": freshness,
                "own": owner,
                "seeded": is_seeded,
            },
        )

    # A. Open findings.
    findings = (
        conn.execute(
            text(
                "SELECT id, rule_id, severity, source, title, fingerprint, details "
                "FROM finding WHERE change_id = :cid AND status = 'open'"
            ),
            {"cid": change_id},
        )
        .mappings()
        .all()
    )
    for f in findings:
        det = dict(f["details"] or {})
        comp = det.get("from_component") or det.get("component")
        ev_conf = (
            derive_evidence_confidence(["code_derived_fact"])
            if f["source"] in ("dependency_graph", "architecture_rule")
            else derive_evidence_confidence(["direct_observation"])
        )
        _upsert(
            fingerprint=f["fingerprint"] or _fp(f"finding:{f['id']}"),
            shared_cause=f["rule_id"] or f["source"],
            source_kind="finding",
            source_ref=str(f["id"]),
            title=f["title"],
            severity=f["severity"],
            likelihood_band="high" if f["severity"] in ("critical", "high") else "medium",
            evidence_confidence=ev_conf,
            freshness="fresh",
            component=comp,
            is_seeded=("[SAMPLE]" in f["title"] or "[SEEDED" in f["title"]),
        )

    # B. Stale evidence.
    stale_evs = (
        conn.execute(
            text(
                """
                SELECT e.id, e.source_type, e.source_external_id, e.sync_status,
                       e.evidence_type, e.excerpt
                FROM evidence e
                JOIN change_evidence ce ON ce.evidence_id = e.id AND ce.tenant_id = e.tenant_id
                WHERE ce.change_id = :cid AND e.valid_until IS NULL AND e.sync_status <> 'fresh'
                """
            ),
            {"cid": change_id},
        )
        .mappings()
        .all()
    )
    for ev in stale_evs:
        ev_excerpt = str(ev.get("excerpt") or "")
        ev_seeded = (
            str(ev["source_type"]).startswith("sample_")
            or "[SAMPLE]" in ev_excerpt
            or "[SEEDED" in ev_excerpt
        )
        _upsert(
            fingerprint=_fp(f"stale_ev:{ev['source_type']}:{ev['source_external_id']}"),
            shared_cause="stale_evidence",
            source_kind="stale_evidence",
            source_ref=str(ev["id"]),
            title=f"Stale evidence: {ev['source_type']}:{ev['source_external_id']}",
            severity="medium",
            likelihood_band="n/a",
            evidence_confidence=derive_evidence_confidence([str(ev["evidence_type"])]),
            freshness=str(ev["sync_status"]),
            is_seeded=ev_seeded,
        )

    # C. Open reassessment tasks.
    tasks = (
        conn.execute(
            text(
                """
                SELECT rt.id, rt.reason, d.rationale
                FROM reassessment_task rt
                JOIN decision d ON d.id = rt.decision_id
                WHERE d.change_id = :cid AND rt.status = 'open'
                """
            ),
            {"cid": change_id},
        )
        .mappings()
        .all()
    )
    for t in tasks:
        t_reason = str(t["reason"] or "")
        t_rat = str(t.get("rationale") or "")
        t_seeded = (
            "[SAMPLE]" in t_reason
            or "[SEEDED" in t_reason
            or "[SAMPLE]" in t_rat
            or "[SEEDED" in t_rat
        )
        _upsert(
            fingerprint=_fp(f"reassessment:{t['id']}"),
            shared_cause="decision_drift",
            source_kind="reassessment_task",
            source_ref=str(t["id"]),
            title=f"Decision reassessment open: {t['reason']}",
            severity="high",
            likelihood_band="medium",
            evidence_confidence="human_statement",
            freshness="stale",
            is_seeded=t_seeded,
        )

    # D. Irreversible rollback releases.
    rels = (
        conn.execute(
            text("SELECT id, version_label, rollback_analysis FROM release WHERE change_id = :cid"),
            {"cid": change_id},
        )
        .mappings()
        .all()
    )
    for r in rels:
        rb = dict(r["rollback_analysis"] or {})
        irrev = int(rb.get("irreversible_count") or 0)
        if irrev > 0:
            _upsert(
                fingerprint=_fp(f"rollback:{r['id']}"),
                shared_cause="irreversible_migration",
                source_kind="rollback_analysis",
                source_ref=str(r["id"]),
                title=f"Irreversible migration on release {r['version_label']} ({irrev} item(s))",
                severity="high",
                likelihood_band="high",
                evidence_confidence="code_derived_static_fact",
                freshness="fresh",
                release_id=UUID(str(r["id"])),
                is_seeded=(
                    "[SAMPLE]" in str(r["version_label"]) or "[SEEDED" in str(r["version_label"])
                ),
            )


def accept_risk_item(
    conn: Connection,
    *,
    tenant_id: UUID,
    risk_item_id: UUID,
    rationale: str,
    expires_at: datetime,
    actor_id: str,
    actor_type: str,
) -> dict[str, Any]:
    now = datetime.now(UTC)
    row = (
        conn.execute(
            text(
                """
                UPDATE risk_item
                SET status = 'accepted',
                    accepted_by = :by,
                    accepted_at = :now,
                    accepted_rationale = :rat,
                    accepted_expires_at = :exp,
                    updated_at = :now
                WHERE id = :id
                RETURNING id, change_id, title, severity, status, accepted_by,
                          accepted_rationale, accepted_expires_at
                """
            ),
            {
                "id": risk_item_id,
                "by": actor_id,
                "now": now,
                "rat": rationale.strip(),
                "exp": expires_at,
            },
        )
        .mappings()
        .first()
    )
    if row is None:
        raise ApiError(ErrorCode.NOT_FOUND, "Risk item not found")
    _audit.record(
        conn,
        tenant_id=tenant_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action="risk_item.accepted",
        target_type="risk_item",
        target_id=str(risk_item_id),
        outcome="success",
        trace_id=get_trace_id(),
        request_id=get_request_id(),
        payload={"expires_at": expires_at.isoformat()},
    )
    return {
        "id": str(row["id"]),
        "status": row["status"],
        "accepted_by": row["accepted_by"],
        "accepted_rationale": row["accepted_rationale"],
        "accepted_expires_at": row["accepted_expires_at"].isoformat(),
    }


def approve_lesson_candidate(
    conn: Connection,
    *,
    tenant_id: UUID,
    candidate_id: UUID,
    actor_id: str,
    actor_type: str,
    component: str | None = None,
    rule_id: str | None = None,
    supersedes_id: UUID | None = None,
) -> dict[str, Any]:
    cand = (
        conn.execute(
            text(
                """
                SELECT id, change_id, release_id, outcome_id, prediction_id,
                       component, rule_id, record_type, title, body, is_seeded
                FROM lesson_candidate WHERE id = :id
                """
            ),
            {"id": candidate_id},
        )
        .mappings()
        .first()
    )
    if cand is None:
        raise ApiError(ErrorCode.NOT_FOUND, "Lesson candidate not found")

    now = datetime.now(UTC)
    conn.execute(
        text(
            "UPDATE lesson_candidate SET status = 'approved', approved_by = :by, "
            "approved_at = :now, updated_at = :now WHERE id = :id"
        ),
        {"id": candidate_id, "by": actor_id, "now": now},
    )
    if supersedes_id is not None:
        conn.execute(
            text(
                "UPDATE memory_record SET status = 'superseded', updated_at = :now WHERE id = :sid"
            ),
            {"sid": supersedes_id, "now": now},
        )

    mem = dict(
        conn.execute(
            text(
                """
                INSERT INTO memory_record (
                    tenant_id, candidate_id, change_id, component, rule_id, record_type,
                    title, body, provenance, source_links, supersedes_id, status,
                    approved_by, approved_at, is_seeded
                ) VALUES (
                    :t, :cand, :cid, :comp, :rid, :rt,
                    :title, :body, CAST(:prov AS jsonb), CAST(:links AS jsonb), :sup, 'active',
                    :by, :now, :seeded
                )
                RETURNING id, component, rule_id, record_type, title, body, status,
                          approved_by, approved_at, is_seeded
                """
            ),
            {
                "t": tenant_id,
                "cand": candidate_id,
                "cid": cand["change_id"],
                "comp": component or cand.get("component"),
                "rid": rule_id or cand.get("rule_id"),
                "rt": cand["record_type"],
                "title": cand["title"],
                "body": cand["body"],
                "prov": json.dumps(
                    {
                        "release_id": str(cand["release_id"]),
                        "outcome_id": str(cand["outcome_id"]),
                        "prediction_id": (
                            str(cand["prediction_id"]) if cand.get("prediction_id") else None
                        ),
                    }
                ),
                "links": json.dumps([str(cand["change_id"]), str(cand["outcome_id"])]),
                "sup": supersedes_id,
                "by": actor_id,
                "now": now,
                "seeded": bool(cand["is_seeded"]),
            },
        )
        .mappings()
        .one()
    )
    _audit.record(
        conn,
        tenant_id=tenant_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action="lesson.approved",
        target_type="memory_record",
        target_id=str(mem["id"]),
        outcome="success",
        trace_id=get_trace_id(),
        request_id=get_request_id(),
        payload={
            "candidate_id": str(candidate_id),
            "record_type": mem["record_type"],
            "seeded": bool(mem["is_seeded"]),
            "sample": bool(mem["is_seeded"]),
        },
    )
    return {
        "id": str(mem["id"]),
        "component": mem.get("component"),
        "rule_id": mem.get("rule_id"),
        "record_type": mem["record_type"],
        "title": mem["title"],
        "body": mem["body"],
        "status": mem["status"],
        "approved_by": mem["approved_by"],
        "approved_at": mem["approved_at"].isoformat(),
        "is_seeded": bool(mem["is_seeded"]),
        "is_sample": bool(mem["is_seeded"]),
    }


def get_change_set_review_priority(
    conn: Connection,
    *,
    tenant_id: UUID,
    change_id: UUID,
) -> dict[str, Any]:
    """Compute explainable change-set review priority (capability 50, no PR object)."""
    from services.api.requirements_service import compute_change_traceability

    imp = (
        conn.execute(
            text(
                "SELECT head_snapshot_id, summary FROM change_impact "
                "WHERE change_id = :cid ORDER BY computed_at DESC LIMIT 1"
            ),
            {"cid": change_id},
        )
        .mappings()
        .first()
    )
    if imp is None:
        return {
            "change_id": str(change_id),
            "subject": "change_set",
            "areas": [],
            "feedback_counts": {"useful": 0, "not_useful": 0, "not_relevant": 0},
        }

    head_sid = UUID(str(imp["head_snapshot_id"]))
    summary = dict(imp["summary"] or {})
    new_viols = list((summary.get("violations") or {}).get("new_violations") or [])
    changed_keys = (
        conn.execute(
            text("SELECT changed_nodes FROM graph_snapshot WHERE id = :sid"),
            {"sid": head_sid},
        ).scalar_one_or_none()
        or []
    )
    changed_nodes = [
        dict(r)
        for r in conn.execute(
            text(
                "SELECT node_key, kind, path, symbol, component "
                "FROM graph_node WHERE snapshot_id = :sid AND node_key = ANY(:keys)"
            ),
            {"sid": head_sid, "keys": list(changed_keys)},
        )
        .mappings()
        .all()
    ]
    graph_edges = [
        dict(r)
        for r in conn.execute(
            text(
                "SELECT src_key, dst_key, relation, resolution, file, line_start "
                "FROM graph_edge WHERE snapshot_id = :sid"
            ),
            {"sid": head_sid},
        )
        .mappings()
        .all()
    ]
    trace = compute_change_traceability(conn, tenant_id=tenant_id, change_id=change_id) or {}
    untested = [r["req_id"] for r in trace.get("rows", []) if r.get("tests") == "none"]
    orphans = {o["node_key"] for o in trace.get("orphan_changes", [])}

    fb_rows = (
        conn.execute(
            text(
                "SELECT area_key, action, reason FROM review_priority_feedback "
                "WHERE change_id = :cid ORDER BY created_at ASC"
            ),
            {"cid": change_id},
        )
        .mappings()
        .all()
    )
    overrides: dict[str, str] = {}
    fb_counts = {"useful": 0, "not_useful": 0, "not_relevant": 0}
    for fb in fb_rows:
        act = str(fb["action"])
        if act in fb_counts:
            fb_counts[act] += 1
        if act == "not_relevant":
            overrides[str(fb["area_key"])] = str(fb["reason"] or "Marked not relevant by reviewer")

    areas = rank_change_set_review_priority(
        changed_nodes=changed_nodes,
        graph_edges=graph_edges,
        new_violations=new_viols,
        untested_req_ids=untested,
        orphan_node_keys=orphans,
        overrides=overrides,
    )
    return {
        "change_id": str(change_id),
        "subject": "change_set",
        "areas": [a.model_dump() for a in areas],
        "feedback_counts": fb_counts,
    }


def get_debt_propagation_report(
    conn: Connection,
    *,
    change_id: UUID | None = None,
) -> dict[str, Any]:
    """Propagate open debt/architecture findings along reverse dependency paths (C32 lite)."""
    if change_id is not None:
        snap_id = conn.execute(
            text(
                "SELECT head_snapshot_id FROM change_impact "
                "WHERE change_id = :cid ORDER BY computed_at DESC LIMIT 1"
            ),
            {"cid": change_id},
        ).scalar_one_or_none()
    else:
        snap_id = conn.execute(
            text("SELECT head_snapshot_id FROM change_impact ORDER BY computed_at DESC LIMIT 1"),
        ).scalar_one_or_none()

    if snap_id is None:
        return {"items": [], "snapshot_id": None}

    nodes = [
        dict(r)
        for r in conn.execute(
            text("SELECT node_key, path, component FROM graph_node WHERE snapshot_id = :sid"),
            {"sid": snap_id},
        )
        .mappings()
        .all()
    ]
    edges = [
        dict(r)
        for r in conn.execute(
            text(
                "SELECT src_key, dst_key, relation, resolution, file, line_start "
                "FROM graph_edge WHERE snapshot_id = :sid"
            ),
            {"sid": snap_id},
        )
        .mappings()
        .all()
    ]
    if change_id is not None:
        f_rows = (
            conn.execute(
                text(
                    "SELECT id, rule_id, title, details FROM finding "
                    "WHERE status = 'open' AND change_id = :cid "
                    "ORDER BY created_at DESC LIMIT 50"
                ),
                {"cid": change_id},
            )
            .mappings()
            .all()
        )
    else:
        f_rows = (
            conn.execute(
                text(
                    "SELECT id, rule_id, title, details FROM finding "
                    "WHERE status = 'open' ORDER BY created_at DESC LIMIT 50"
                ),
            )
            .mappings()
            .all()
        )
    debt_items: list[dict[str, Any]] = []
    for f in f_rows:
        det = dict(f["details"] or {})
        src_node = det.get("file") or det.get("src_key") or det.get("source_node")
        debt_items.append(
            {
                "id": str(f["id"]),
                "title": f["title"],
                "rule_id": f["rule_id"],
                "source_component": det.get("from_component") or det.get("component"),
                "source_node": src_node,
            }
        )

    propagated = compute_debt_propagation(debt_items=debt_items, nodes=nodes, edges=edges)
    return {
        "snapshot_id": str(snap_id),
        "items": [p.model_dump() for p in propagated],
    }
