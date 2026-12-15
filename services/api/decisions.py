"""Decision drift re-evaluation engine, observation loader, and release readiness aggregator."""

import json
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from odin_decision_drift import (
    EVALUATOR_REGISTRY,
    ConditionResult,
    DecisionValidity,
    ObservationBundle,
    RollbackClass,
    classify_rollback,
    compute_decision_validity,
)
from odin_evidence.audit import AuditWriter
from odin_evidence.redaction import redact_dict
from sqlalchemy import text
from sqlalchemy.engine import Connection

from services.api.errors import ApiError, ErrorCode
from services.api.log import get_request_id, get_trace_id

_audit = AuditWriter()


def record_observation(
    conn: Connection,
    *,
    tenant_id: UUID,
    source_type: str,
    source_external_id: str,
    obs_key: str,
    observed_value: dict[str, Any],
    source_origin: str,
    source_version: str | None = None,
    evidence_ids: list[UUID] | None = None,
    observed_at: datetime | None = None,
    expires_at: datetime | None = None,
    recorded_by: str | None = None,
) -> UUID:
    clean_val = redact_dict(observed_value)
    obs_id = conn.execute(
        text(
            """
            INSERT INTO source_observation (
                tenant_id, source_type, source_external_id, obs_key,
                observed_value, source_origin, source_version, evidence_ids,
                observed_at, expires_at, recorded_by
            ) VALUES (
                :t, :st, :se, :ok, CAST(:val AS jsonb), :origin, :sver,
                :eids, :oat, :exp, :by
            )
            RETURNING id
            """
        ),
        {
            "t": tenant_id,
            "st": source_type,
            "se": source_external_id,
            "ok": obs_key,
            "val": json.dumps(clean_val, ensure_ascii=False),
            "origin": source_origin,
            "sver": source_version,
            "eids": list(evidence_ids or []),
            "oat": observed_at or datetime.now(UTC),
            "exp": expires_at,
            "by": recorded_by,
        },
    ).scalar_one()
    return UUID(str(obs_id))


def capture_condition_baseline(
    conn: Connection,
    *,
    change_id: UUID,
    cond_type: str,
    params: dict[str, Any],
    explicit_baseline: dict[str, Any] | None = None,
) -> dict[str, Any]:
    if explicit_baseline:
        return redact_dict(explicit_baseline)
    if cond_type == "source_version_unchanged":
        st = str(params.get("source_type") or "")
        se = str(params.get("source_external_id") or "")
        ev = (
            conn.execute(
                text(
                    """
                    SELECT source_version, content_hash
                    FROM evidence
                    WHERE source_type = :st AND source_external_id = :se AND valid_until IS NULL
                    ORDER BY observed_at DESC LIMIT 1
                    """
                ),
                {"st": st, "se": se},
            )
            .mappings()
            .first()
        )
        if ev is not None:
            return {
                "source_version": ev["source_version"],
                "content_hash": ev["content_hash"],
            }
        obs = (
            conn.execute(
                text(
                    """
                    SELECT source_version, observed_value
                    FROM source_observation
                    WHERE source_type = :st AND source_external_id = :se
                      AND obs_key = 'source_version'
                    ORDER BY observed_at DESC LIMIT 1
                    """
                ),
                {"st": st, "se": se},
            )
            .mappings()
            .first()
        )
        if obs is not None:
            return {
                "source_version": obs["source_version"],
                "content_hash": (obs["observed_value"] or {}).get("content_hash"),
            }
    return {}


def _load_observation_for_condition(
    conn: Connection,
    *,
    change_id: UUID,
    decision_id: UUID,
    cond_type: str,
    params: dict[str, Any],
) -> ObservationBundle:
    if cond_type == "jira_issue_status":
        issue_key = str(params.get("issue_key") or "")
        obs_row = (
            conn.execute(
                text(
                    """
                    SELECT observed_value, source_origin, source_version, evidence_ids, observed_at
                    FROM source_observation
                    WHERE source_type = 'jira_issue'
                      AND source_external_id = :key
                      AND obs_key = 'jira_status'
                    ORDER BY observed_at DESC, created_at DESC LIMIT 1
                    """
                ),
                {"key": issue_key},
            )
            .mappings()
            .first()
        )
        ev_row = (
            conn.execute(
                text(
                    """
                    SELECT id, provenance, source_version, observed_at, sync_status, stale_since
                    FROM evidence
                    WHERE source_type = 'jira_issue'
                      AND source_external_id = :key
                      AND valid_until IS NULL
                    ORDER BY observed_at DESC LIMIT 1
                    """
                ),
                {"key": issue_key},
            )
            .mappings()
            .first()
        )
        if obs_row is None and ev_row is None:
            return ObservationBundle(available=False, source=f"jira_issue:{issue_key}")

        # Pick whichever observation is newer; if evidence was marked stale AFTER the observation,
        # treat the observation as stale (-> unknown).
        if obs_row is not None and (
            ev_row is None or obs_row["observed_at"] >= ev_row["observed_at"]
        ):
            is_stale = bool(
                ev_row is not None
                and str(ev_row["sync_status"]) != "fresh"
                and (
                    ev_row["stale_since"] is None or ev_row["stale_since"] >= obs_row["observed_at"]
                )
            )
            return ObservationBundle(
                available=True,
                stale=is_stale,
                observed=dict(obs_row["observed_value"] or {}),
                evidence_ids=[UUID(str(e)) for e in (obs_row["evidence_ids"] or [])],
                source=f"jira_issue:{issue_key} ({obs_row['source_origin']})",
                source_version=obs_row["source_version"],
                observed_at=obs_row["observed_at"],
            )

        if ev_row is None:
            return ObservationBundle(available=False, source=f"jira_issue:{issue_key}")
        prov = ev_row["provenance"] or {}
        return ObservationBundle(
            available=True,
            stale=str(ev_row["sync_status"]) != "fresh",
            observed={"status": prov.get("status")},
            evidence_ids=[UUID(str(ev_row["id"]))],
            source=f"jira_issue:{issue_key} (evidence)",
            source_version=ev_row["source_version"],
            observed_at=ev_row["observed_at"],
        )

    if cond_type == "source_version_unchanged":
        st = str(params.get("source_type") or "")
        se = str(params.get("source_external_id") or "")
        ev_row = (
            conn.execute(
                text(
                    """
                    SELECT id, source_version, content_hash, observed_at, sync_status
                    FROM evidence
                    WHERE source_type = :st AND source_external_id = :se AND valid_until IS NULL
                    ORDER BY observed_at DESC LIMIT 1
                    """
                ),
                {"st": st, "se": se},
            )
            .mappings()
            .first()
        )
        obs_row = (
            conn.execute(
                text(
                    """
                    SELECT observed_value, source_origin, source_version, evidence_ids, observed_at
                    FROM source_observation
                    WHERE source_type = :st AND source_external_id = :se
                      AND obs_key = 'source_version'
                    ORDER BY observed_at DESC, created_at DESC LIMIT 1
                    """
                ),
                {"st": st, "se": se},
            )
            .mappings()
            .first()
        )
        if ev_row is None and obs_row is None:
            return ObservationBundle(available=False, source=f"{st}:{se}")

        if obs_row is not None and (
            ev_row is None or obs_row["observed_at"] >= ev_row["observed_at"]
        ):
            val = dict(obs_row["observed_value"] or {})
            is_stale = bool(ev_row is not None and str(ev_row["sync_status"]) != "fresh")
            return ObservationBundle(
                available=True,
                stale=is_stale,
                observed=val,
                evidence_ids=[UUID(str(e)) for e in (obs_row["evidence_ids"] or [])],
                source=f"{st}:{se} ({obs_row['source_origin']})",
                source_version=obs_row["source_version"] or val.get("source_version"),
                observed_at=obs_row["observed_at"],
            )

        if ev_row is None:
            return ObservationBundle(available=False, source=f"{st}:{se}")
        return ObservationBundle(
            available=True,
            stale=str(ev_row["sync_status"]) != "fresh",
            observed={
                "source_version": ev_row["source_version"],
                "content_hash": ev_row["content_hash"],
            },
            evidence_ids=[UUID(str(ev_row["id"]))],
            source=f"{st}:{se}",
            source_version=ev_row["source_version"],
            observed_at=ev_row["observed_at"],
        )

    if cond_type == "evidence_fresh":
        ev_type = params.get("evidence_type")
        if ev_type:
            row = (
                conn.execute(
                    text(
                        """
                        SELECT e.id, e.source_type, e.source_external_id, e.source_version,
                               e.observed_at, e.last_verified_at, e.sync_status
                        FROM evidence e
                        JOIN change_evidence ce
                          ON ce.evidence_id = e.id AND ce.tenant_id = e.tenant_id
                        WHERE ce.change_id = :chg AND e.valid_until IS NULL
                          AND e.evidence_type::text = :et
                        ORDER BY COALESCE(e.last_verified_at, e.observed_at) DESC LIMIT 1
                        """
                    ),
                    {"chg": change_id, "et": str(ev_type)},
                )
                .mappings()
                .first()
            )
        else:
            row = (
                conn.execute(
                    text(
                        """
                        SELECT e.id, e.source_type, e.source_external_id, e.source_version,
                               e.observed_at, e.last_verified_at, e.sync_status
                        FROM evidence e
                        JOIN change_evidence ce
                          ON ce.evidence_id = e.id AND ce.tenant_id = e.tenant_id
                        WHERE ce.change_id = :chg AND e.valid_until IS NULL
                        ORDER BY COALESCE(e.last_verified_at, e.observed_at) ASC LIMIT 1
                        """
                    ),
                    {"chg": change_id},
                )
                .mappings()
                .first()
            )
        if row is None:
            return ObservationBundle(available=False, source="evidence")
        obs_ts = row["last_verified_at"] or row["observed_at"]
        return ObservationBundle(
            available=True,
            stale=str(row["sync_status"]) != "fresh",
            observed={"sync_status": str(row["sync_status"])},
            evidence_ids=[UUID(str(row["id"]))],
            source=f"{row['source_type']}:{row['source_external_id']}",
            source_version=row["source_version"],
            observed_at=obs_ts,
        )

    if cond_type == "test_result_pass":
        row = (
            conn.execute(
                text(
                    """
                    SELECT e.id, e.source_type, e.source_external_id, e.source_version,
                           e.provenance, e.observed_at, e.sync_status
                    FROM evidence e
                    JOIN change_evidence ce
                      ON ce.evidence_id = e.id AND ce.tenant_id = e.tenant_id
                    WHERE ce.change_id = :chg AND e.valid_until IS NULL
                      AND e.evidence_type = 'test_result'
                    ORDER BY e.observed_at DESC LIMIT 1
                    """
                ),
                {"chg": change_id},
            )
            .mappings()
            .first()
        )
        if row is None:
            return ObservationBundle(available=False, source="test_result")
        prov = dict(row["provenance"] or {})
        return ObservationBundle(
            available=True,
            stale=str(row["sync_status"]) != "fresh",
            observed={"passed": prov.get("passed"), "status": prov.get("status")},
            evidence_ids=[UUID(str(row["id"]))],
            source=f"{row['source_type']}:{row['source_external_id']}",
            source_version=row["source_version"],
            observed_at=row["observed_at"],
        )

    if cond_type == "no_open_findings":
        rows = (
            conn.execute(
                text(
                    """
                    SELECT id, severity, source, evidence_ids
                    FROM finding
                    WHERE change_id = :chg AND status = 'open'
                    """
                ),
                {"chg": change_id},
            )
            .mappings()
            .all()
        )
        ev_ids: list[UUID] = []
        for r in rows:
            for eid in r["evidence_ids"] or []:
                ev_ids.append(UUID(str(eid)))
        return ObservationBundle(
            available=True,
            observed={
                "open_findings": [
                    {"id": str(r["id"]), "severity": r["severity"], "source": r["source"]}
                    for r in rows
                ]
            },
            evidence_ids=ev_ids,
            source="finding",
            observed_at=datetime.now(UTC),
        )

    if cond_type == "approval_recorded":
        role_or_user = params.get("role_or_user")
        row = (
            conn.execute(
                text(
                    """
                    SELECT id, status, decided_by, decided_at, execution_id, role_or_user
                    FROM approval_request
                    WHERE (
                        decision_id = :dec_id
                        OR (change_id = :chg AND approval_type = 'decision_condition')
                    )
                      AND status IN ('approved', 'rejected')
                      AND (:req IS NULL OR role_or_user = :req OR decided_by = :req)
                    ORDER BY decided_at DESC LIMIT 1
                    """
                ),
                {"dec_id": decision_id, "chg": change_id, "req": role_or_user},
            )
            .mappings()
            .first()
        )
        if row is None:
            return ObservationBundle(available=False, source="approval_request")
        decided_by = str(row["decided_by"] or "")
        is_human = (
            bool(decided_by) and not decided_by.startswith("agent:") and row["execution_id"] is None
        )
        return ObservationBundle(
            available=True,
            observed={
                "approval_id": str(row["id"]),
                "status": row["status"],
                "decided_by": decided_by,
                "decided_by_human": is_human,
            },
            source="approval_request",
            observed_at=row["decided_at"],
        )

    if cond_type == "manual_attestation":
        att_key = str(params.get("key") or "default")
        row = (
            conn.execute(
                text(
                    """
                    SELECT observed_value, observed_at, expires_at, recorded_by
                    FROM source_observation
                    WHERE source_type = 'manual_attestation'
                      AND source_external_id = :chg_str
                      AND obs_key = :k
                      AND source_origin = 'manual'
                    ORDER BY observed_at DESC LIMIT 1
                    """
                ),
                {"chg_str": str(change_id), "k": att_key},
            )
            .mappings()
            .first()
        )
        if row is None:
            return ObservationBundle(available=False, source="manual_attestation")
        return ObservationBundle(
            available=True,
            observed=dict(row["observed_value"] or {}),
            source=f"manual_attestation:{att_key}",
            observed_at=row["observed_at"],
            expires_at=row["expires_at"],
        )

    if cond_type == "requirements_traced":
        from services.api.requirements_service import compute_change_traceability

        tenant_id_val = conn.execute(
            text("SELECT NULLIF(current_setting('odin.tenant_id', true), '')::uuid")
        ).scalar_one_or_none()
        if tenant_id_val is None:
            return ObservationBundle(available=False, source="requirements_traceability")
        matrix = compute_change_traceability(
            conn,
            tenant_id=UUID(str(tenant_id_val)),
            change_id=change_id,
        )
        if matrix is None:
            return ObservationBundle(available=False, source="requirements_traceability")
        return ObservationBundle(
            available=True,
            observed=matrix,
            source=f"intent_snapshot:v{matrix.get('snapshot_version')}",
            source_version=str(matrix.get("snapshot_version") or ""),
            observed_at=datetime.now(UTC),
        )

    return ObservationBundle(available=False, source=cond_type)


def evaluate_decision(
    conn: Connection,
    *,
    tenant_id: UUID,
    decision_id: UUID,
    trigger_source: str,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Deterministically re-evaluate a decision under a per-decision advisory lock.

    Idempotent: if no condition result changed and a validity row already exists, makes
    zero writes and opens zero duplicate reassessment tasks.
    Never modifies `decision.verdict`.
    """
    current_time = now or datetime.now(UTC)

    # Serialize parallel workers evaluating the same decision.
    conn.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:lk, 0))"),
        {"lk": f"decision_eval:{tenant_id}:{decision_id}"},
    )

    dec = (
        conn.execute(
            text(
                "SELECT id, change_id, version, verdict, rationale, status "
                "FROM decision WHERE id = :id"
            ),
            {"id": decision_id},
        )
        .mappings()
        .first()
    )
    if dec is None:
        raise ApiError(ErrorCode.NOT_FOUND, "Decision not found")

    change_id = UUID(str(dec["change_id"]))
    conditions = (
        conn.execute(
            text(
                "SELECT id, key, type, params, required, baseline "
                "FROM decision_condition WHERE decision_id = :id ORDER BY key ASC"
            ),
            {"id": decision_id},
        )
        .mappings()
        .all()
    )

    prev_val_row = (
        conn.execute(
            text(
                "SELECT validity, computed_at, explanation "
                "FROM decision_validity WHERE decision_id = :id "
                "ORDER BY computed_at DESC, created_at DESC LIMIT 1"
            ),
            {"id": decision_id},
        )
        .mappings()
        .first()
    )
    prev_validity = str(prev_val_row["validity"]) if prev_val_row else None

    # Guard against out-of-order older evaluation overwriting a newer one.
    if prev_val_row is not None and prev_val_row["computed_at"] > current_time:
        return {
            "decision_id": str(decision_id),
            "validity": prev_validity,
            "changed": False,
            "explanation": list(prev_val_row["explanation"] or []),
        }

    eval_pairs: list[tuple[bool, ConditionResult]] = []
    explanation: list[dict[str, Any]] = []
    any_cond_changed = False
    all_evidence_ids: list[UUID] = []
    pending_inserts: list[dict[str, Any]] = []

    for cond in conditions:
        cond_id = UUID(str(cond["id"]))
        cond_type = str(cond["type"])
        spec = EVALUATOR_REGISTRY.get(cond_type)
        if spec is None:
            out_result = ConditionResult.UNKNOWN
            out_observed: dict[str, Any] = {}
            out_ev_ids: list[UUID] = []
            out_source = cond_type
            out_ver = None
            out_obs_at = None
            out_reason = f"Unsupported condition type '{cond_type}'"
        else:
            bundle = _load_observation_for_condition(
                conn,
                change_id=change_id,
                decision_id=decision_id,
                cond_type=cond_type,
                params=dict(cond["params"] or {}),
            )
            ev_out = spec.evaluate(
                dict(cond["params"] or {}),
                dict(cond["baseline"] or {}),
                bundle,
                current_time,
            )
            out_result = ev_out.result
            out_observed = redact_dict(ev_out.observed)
            out_ev_ids = list(ev_out.evidence_ids)
            out_source = ev_out.source
            out_ver = ev_out.source_version
            out_obs_at = ev_out.observed_at
            out_reason = ev_out.reason

        eval_pairs.append((bool(cond["required"]), out_result))
        all_evidence_ids.extend(out_ev_ids)

        prev_ev = (
            conn.execute(
                text(
                    "SELECT result, observed, source_version "
                    "FROM condition_evaluation WHERE condition_id = :cid "
                    "ORDER BY evaluated_at DESC, created_at DESC LIMIT 1"
                ),
                {"cid": cond_id},
            )
            .mappings()
            .first()
        )
        prev_res = str(prev_ev["result"]) if prev_ev else None

        changed = (
            prev_ev is None
            or prev_res != out_result.value
            or prev_ev["source_version"] != out_ver
            or dict(prev_ev["observed"] or {}) != out_observed
        )
        if changed:
            any_cond_changed = True
            pending_inserts.append(
                {
                    "decision_id": decision_id,
                    "condition_id": cond_id,
                    "result": out_result.value,
                    "observed": out_observed,
                    "evidence_ids": out_ev_ids,
                    "source_version": out_ver,
                    "reason": out_reason,
                }
            )
        if prev_res != out_result.value or (
            prev_ev is None and out_result is not ConditionResult.SATISFIED
        ):
            explanation.append(
                {
                    "condition": cond["key"],
                    "type": cond_type,
                    "from": prev_res,
                    "to": out_result.value,
                    "observed": out_observed,
                    "source": out_source,
                    "source_version": out_ver,
                    "observed_at": out_obs_at.isoformat() if out_obs_at else None,
                    "reason": out_reason,
                }
            )

    new_validity = compute_decision_validity(eval_pairs)
    validity_changed = prev_validity != new_validity.value

    # Idempotent no-op when nothing changed.
    if not any_cond_changed and not validity_changed and prev_val_row is not None:
        return {
            "decision_id": str(decision_id),
            "validity": new_validity.value,
            "changed": False,
            "explanation": list(prev_val_row["explanation"] or []),
        }

    for item in pending_inserts:
        conn.execute(
            text(
                """
                INSERT INTO condition_evaluation (
                    tenant_id, decision_id, condition_id, evaluated_at, result,
                    observed, evidence_ids, source_version, reason, trigger_source
                ) VALUES (
                    :t, :did, :cid, :now, CAST(:res AS condition_result_enum),
                    CAST(:obs AS jsonb), :eids, :sver, :reason, :trig
                )
                """
            ),
            {
                "t": tenant_id,
                "did": item["decision_id"],
                "cid": item["condition_id"],
                "now": current_time,
                "res": item["result"],
                "obs": json.dumps(item["observed"], ensure_ascii=False),
                "eids": item["evidence_ids"],
                "sver": item["source_version"],
                "reason": item["reason"],
                "trig": trigger_source,
            },
        )

    reassessment_task_id = None
    if validity_changed or prev_val_row is None:
        conn.execute(
            text(
                """
                INSERT INTO decision_validity (
                    tenant_id, decision_id, validity, computed_at,
                    previous_validity, explanation
                ) VALUES (
                    :t, :did, CAST(:val AS decision_validity_enum), :now,
                    CAST(:prev AS decision_validity_enum), CAST(:expl AS jsonb)
                )
                """
            ),
            {
                "t": tenant_id,
                "did": decision_id,
                "val": new_validity.value,
                "now": current_time,
                "prev": prev_validity,
                "expl": json.dumps(explanation, ensure_ascii=False),
            },
        )

        # Open a deduplicated reassessment_task when validity becomes potentially_stale or invalid.
        if new_validity in (DecisionValidity.POTENTIALLY_STALE, DecisionValidity.INVALID):
            existing_task = conn.execute(
                text(
                    "SELECT id FROM reassessment_task "
                    "WHERE decision_id = :did AND status = 'open' LIMIT 1"
                ),
                {"did": decision_id},
            ).scalar_one_or_none()
            if existing_task is None:
                task_reason = (
                    "; ".join(e["reason"] for e in explanation[:3])
                    or f"Decision validity changed to {new_validity.value}"
                )
                reassessment_task_id = str(
                    conn.execute(
                        text(
                            """
                            INSERT INTO reassessment_task (
                                tenant_id, decision_id, reason, status, opened_at
                            ) VALUES (:t, :did, :reason, 'open', :now)
                            RETURNING id
                            """
                        ),
                        {
                            "t": tenant_id,
                            "did": decision_id,
                            "reason": task_reason[:500],
                            "now": current_time,
                        },
                    ).scalar_one()
                )
            else:
                reassessment_task_id = str(existing_task)

        _audit.record(
            conn,
            tenant_id=tenant_id,
            actor_type="system",
            actor_id=f"decision-evaluator:{trigger_source}",
            action="decision.validity.changed",
            target_type="change",
            target_id=str(change_id),
            outcome="success",
            trace_id=get_trace_id(),
            request_id=get_request_id(),
            evidence_ids=list(dict.fromkeys(all_evidence_ids)),
            payload={
                "decision_id": str(decision_id),
                "from": prev_validity,
                "to": new_validity.value,
                "trigger": trigger_source,
                "explanation": explanation,
                "reassessment_task_id": reassessment_task_id,
            },
        )

    return {
        "decision_id": str(decision_id),
        "validity": new_validity.value,
        "previous_validity": prev_validity,
        "changed": validity_changed or any_cond_changed,
        "explanation": explanation,
        "reassessment_task_id": reassessment_task_id,
    }


def reevaluate_decisions_for_change(
    conn: Connection,
    *,
    tenant_id: UUID,
    change_id: UUID,
    trigger_source: str,
) -> list[dict[str, Any]]:
    ids = [
        UUID(str(did))
        for did in conn.execute(
            text("SELECT id FROM decision WHERE change_id = :chg AND status = 'current'"),
            {"chg": change_id},
        ).scalars()
    ]
    return [
        evaluate_decision(conn, tenant_id=tenant_id, decision_id=did, trigger_source=trigger_source)
        for did in ids
    ]


def reevaluate_decisions_for_source(
    conn: Connection,
    *,
    tenant_id: UUID,
    source_type: str,
    source_external_id: str,
    trigger_source: str,
) -> list[dict[str, Any]]:
    """Find all current decisions impacted by a source (directly or via condition params)."""
    rows = conn.execute(
        text(
            """
            SELECT DISTINCT d.id
            FROM decision d
            LEFT JOIN decision_condition dc
              ON dc.decision_id = d.id AND dc.tenant_id = d.tenant_id
            LEFT JOIN change c ON c.id = d.change_id AND c.tenant_id = d.tenant_id
            LEFT JOIN change_evidence ce
              ON ce.change_id = d.change_id AND ce.tenant_id = d.tenant_id
            LEFT JOIN evidence e ON e.id = ce.evidence_id AND e.tenant_id = d.tenant_id
            WHERE d.status = 'current'
              AND (
                (c.source_type = :st AND c.source_external_id = :se)
                OR (e.source_type = :st AND e.source_external_id = :se)
                OR (dc.params->>'source_external_id' = :se)
                OR (dc.params->>'issue_key' = :se)
              )
            """
        ),
        {"st": source_type, "se": source_external_id},
    ).scalars()
    return [
        evaluate_decision(
            conn, tenant_id=tenant_id, decision_id=UUID(str(did)), trigger_source=trigger_source
        )
        for did in rows
    ]


def get_decision_detail(conn: Connection, decision_id: UUID) -> dict[str, Any]:
    dec = (
        conn.execute(
            text(
                "SELECT id, change_id, version, verdict, rationale, decided_by, decided_at, "
                "valid_from, valid_until, supersedes_id, status "
                "FROM decision WHERE id = :id"
            ),
            {"id": decision_id},
        )
        .mappings()
        .first()
    )
    if dec is None:
        raise ApiError(ErrorCode.NOT_FOUND, "Decision not found")

    val_row = (
        conn.execute(
            text(
                "SELECT validity, computed_at, previous_validity, explanation "
                "FROM decision_validity WHERE decision_id = :id "
                "ORDER BY computed_at DESC, created_at DESC LIMIT 1"
            ),
            {"id": decision_id},
        )
        .mappings()
        .first()
    )

    conds = (
        conn.execute(
            text(
                """
                SELECT dc.id, dc.key, dc.type, dc.params, dc.required, dc.baseline,
                       ce.result, ce.observed, ce.evidence_ids, ce.source_version,
                       ce.reason, ce.evaluated_at, ce.trigger_source
                FROM decision_condition dc
                LEFT JOIN LATERAL (
                    SELECT result, observed, evidence_ids, source_version, reason,
                           evaluated_at, trigger_source
                    FROM condition_evaluation
                    WHERE condition_id = dc.id
                    ORDER BY evaluated_at DESC, created_at DESC
                    LIMIT 1
                ) ce ON true
                WHERE dc.decision_id = :id
                ORDER BY dc.key ASC
                """
            ),
            {"id": decision_id},
        )
        .mappings()
        .all()
    )

    tasks = (
        conn.execute(
            text(
                "SELECT id, reason, status, opened_at, resolved_by, resolved_at, resolution_note "
                "FROM reassessment_task WHERE decision_id = :id ORDER BY opened_at DESC"
            ),
            {"id": decision_id},
        )
        .mappings()
        .all()
    )

    return {
        "id": str(dec["id"]),
        "change_id": str(dec["change_id"]),
        "version": int(dec["version"]),
        "verdict": str(dec["verdict"]),
        "rationale": dec["rationale"],
        "decided_by": dec["decided_by"],
        "decided_at": dec["decided_at"].isoformat(),
        "status": dec["status"],
        "supersedes_id": str(dec["supersedes_id"]) if dec["supersedes_id"] else None,
        "validity": str(val_row["validity"]) if val_row else "unknown",
        "previous_validity": str(val_row["previous_validity"])
        if val_row and val_row["previous_validity"]
        else None,
        "computed_at": val_row["computed_at"].isoformat() if val_row else None,
        "explanation": list(val_row["explanation"] or []) if val_row else [],
        "conditions": [
            {
                "id": str(c["id"]),
                "key": c["key"],
                "type": c["type"],
                "params": dict(c["params"] or {}),
                "required": bool(c["required"]),
                "baseline": dict(c["baseline"] or {}),
                "result": str(c["result"]) if c["result"] else "unknown",
                "observed": dict(c["observed"] or {}),
                "evidence_ids": [str(e) for e in (c["evidence_ids"] or [])],
                "source_version": c["source_version"],
                "reason": c["reason"],
                "evaluated_at": c["evaluated_at"].isoformat() if c["evaluated_at"] else None,
                "trigger_source": c["trigger_source"],
            }
            for c in conds
        ],
        "reassessment_tasks": [
            {
                "id": str(t["id"]),
                "reason": t["reason"],
                "status": t["status"],
                "opened_at": t["opened_at"].isoformat(),
                "resolved_by": t["resolved_by"],
                "resolved_at": t["resolved_at"].isoformat() if t["resolved_at"] else None,
                "resolution_note": t["resolution_note"],
            }
            for t in tasks
        ],
    }


def compute_readiness(
    conn: Connection,
    *,
    tenant_id: UUID,
    release_id: UUID,
) -> dict[str, Any]:
    """Aggregate release readiness across separate dimensions (never collapsed into one score)."""
    rel = (
        conn.execute(
            text(
                "SELECT id, change_id, project_key, version_label, status, rollback_analysis "
                "FROM release WHERE id = :id"
            ),
            {"id": release_id},
        )
        .mappings()
        .first()
    )
    if rel is None:
        raise ApiError(ErrorCode.NOT_FOUND, "Release not found")

    now = datetime.now(UTC)
    change_id = UUID(str(rel["change_id"])) if rel["change_id"] else None
    blockers: list[dict[str, Any]] = []
    unknowns: list[dict[str, Any]] = []
    oldest_obs_at: datetime | None = None
    confidences: list[float] = []
    ev_seeded_flags: list[bool] = []

    # 1. Decision validity check.
    if change_id is not None:
        cur_dec = (
            conn.execute(
                text(
                    "SELECT id, verdict FROM decision "
                    "WHERE change_id = :chg AND status = 'current' ORDER BY version DESC LIMIT 1"
                ),
                {"chg": change_id},
            )
            .mappings()
            .first()
        )
        if cur_dec is None:
            unknowns.append(
                {
                    "key": "decision_valid",
                    "source": f"change:{change_id}",
                    "reason": "No current human decision recorded on Change",
                }
            )
        else:
            val_row = (
                conn.execute(
                    text(
                        "SELECT validity FROM decision_validity "
                        "WHERE decision_id = :did ORDER BY computed_at DESC LIMIT 1"
                    ),
                    {"did": cur_dec["id"]},
                )
                .mappings()
                .first()
            )
            val = str(val_row["validity"]) if val_row else "unknown"
            if str(cur_dec["verdict"]) == "hold":
                blockers.append(
                    {
                        "key": "decision_verdict",
                        "source": f"decision:{cur_dec['id']}",
                        "reason": "Current human decision verdict is 'hold'",
                    }
                )
            elif val == "invalid":
                blockers.append(
                    {
                        "key": "decision_valid",
                        "source": f"decision:{cur_dec['id']}",
                        "reason": (
                            "Current decision is invalid (one or more required conditions violated)"
                        ),
                    }
                )
            elif val != "valid":
                unknowns.append(
                    {
                        "key": "decision_valid",
                        "source": f"decision:{cur_dec['id']}",
                        "reason": f"Current decision validity is '{val}'",
                    }
                )

        # 2. Open blocker/critical findings.
        open_blockers = (
            conn.execute(
                text(
                    "SELECT id, severity, source, title FROM finding "
                    "WHERE change_id = :chg AND status = 'open' "
                    "AND severity IN ('blocker', 'critical')"
                ),
                {"chg": change_id},
            )
            .mappings()
            .all()
        )
        for f in open_blockers:
            blockers.append(
                {
                    "key": f"finding:{f['id']}",
                    "source": f["source"],
                    "reason": f"Open {f['severity']} finding: {f['title'] or f['id']}",
                }
            )

        # 3. Active evidence freshness & confidence + test_result_pass.
        ev_rows = (
            conn.execute(
                text(
                    """
                    SELECT e.id, e.evidence_type, e.provenance, e.confidence,
                           e.observed_at, e.sync_status, e.excerpt
                    FROM evidence e
                    JOIN change_evidence ce
                      ON ce.evidence_id = e.id AND ce.tenant_id = e.tenant_id
                    WHERE ce.change_id = :chg AND e.valid_until IS NULL
                    """
                ),
                {"chg": change_id},
            )
            .mappings()
            .all()
        )
        test_ev = None
        for e in ev_rows:
            excerpt_txt = str(e.get("excerpt") or "")
            prov_obj = e["provenance"] if isinstance(e["provenance"], dict) else {}
            is_seeded = (
                "[SEEDED" in excerpt_txt
                or "[SAMPLE]" in excerpt_txt
                or bool(prov_obj.get("sample"))
            )
            ev_seeded_flags.append(is_seeded)
            if e["confidence"] is not None:
                confidences.append(float(e["confidence"]))
            if oldest_obs_at is None or e["observed_at"] < oldest_obs_at:
                oldest_obs_at = e["observed_at"]
            if str(e["evidence_type"]) == "test_result":
                if test_ev is None or e["observed_at"] > test_ev["observed_at"]:
                    test_ev = e

        if test_ev is None:
            unknowns.append(
                {
                    "key": "test_result_pass",
                    "source": "evidence:test_result",
                    "reason": "No test_result evidence present on Change",
                }
            )
        else:
            prov = test_ev["provenance"] or {}
            if str(test_ev["sync_status"]) != "fresh":
                unknowns.append(
                    {
                        "key": "test_result_pass",
                        "source": f"evidence:{test_ev['id']}",
                        "reason": "Latest test_result evidence is stale",
                    }
                )
            elif prov.get("passed") is False or str(prov.get("status", "")).lower() in (
                "fail",
                "failed",
            ):
                blockers.append(
                    {
                        "key": "test_result_pass",
                        "source": f"evidence:{test_ev['id']}",
                        "reason": "Latest test_result evidence failed",
                    }
                )
            elif not (
                prov.get("passed") is True
                or str(prov.get("status", "")).lower() in ("pass", "passed")
            ):
                unknowns.append(
                    {
                        "key": "test_result_pass",
                        "source": f"evidence:{test_ev['id']}",
                        "reason": "test_result evidence lacks explicit pass/fail",
                    }
                )

    # 4. Rollback classification & irreversible exception check.
    rb = rel["rollback_analysis"]
    approvals = (
        conn.execute(
            text(
                "SELECT id, approval_type, status, decided_by, decision_reason, "
                "decided_at, execution_id "
                "FROM approval_request WHERE release_id = :rid ORDER BY created_at DESC"
            ),
            {"rid": release_id},
        )
        .mappings()
        .all()
    )
    has_rollback_exception = any(
        a["approval_type"] == "rollback_exception"
        and a["status"] == "approved"
        and bool(a["decided_by"])
        and a["execution_id"] is None
        for a in approvals
    )

    if not rb:
        unknowns.append(
            {
                "key": "rollback_classification",
                "source": f"release:{release_id}",
                "reason": "No rollback analysis has been run for this release",
            }
        )
    else:
        rb_class = str(rb.get("classification") or "unknown")
        if rb_class == RollbackClass.IRREVERSIBLE.value and not has_rollback_exception:
            blockers.append(
                {
                    "key": "rollback_irreversible",
                    "source": f"release:{release_id}:rollback_analysis",
                    "reason": (
                        f"{rb.get('irreversible_count', 1)} irreversible migration/change item(s) "
                        "require an explicit human rollback_exception approval"
                    ),
                }
            )
        elif rb_class == RollbackClass.UNKNOWN.value:
            unknowns.append(
                {
                    "key": "rollback_classification",
                    "source": f"release:{release_id}:rollback_analysis",
                    "reason": "Rollback analysis contains unparsed/unknown items",
                }
            )

    # 5. Release-level required approval conditions.
    rel_conds = (
        conn.execute(
            text(
                "SELECT key, type, params, required FROM release_condition WHERE release_id = :rid"
            ),
            {"rid": release_id},
        )
        .mappings()
        .all()
    )
    for rc in rel_conds:
        if rc["type"] == "approval_recorded" and rc["required"]:
            has_rel_app = any(
                a["approval_type"] == "release"
                and a["status"] == "approved"
                and bool(a["decided_by"])
                and a["execution_id"] is None
                for a in approvals
            )
            if not has_rel_app:
                unknowns.append(
                    {
                        "key": rc["key"],
                        "source": "approval_request:release",
                        "reason": f"Required release approval ({rc['params']}) not yet recorded",
                    }
                )

    ready = len(blockers) == 0 and len(unknowns) == 0
    freshness_age_s = (
        round((now - oldest_obs_at).total_seconds(), 1) if oldest_obs_at is not None else None
    )
    all_seeded = bool(ev_seeded_flags) and all(ev_seeded_flags)
    avg_conf = (
        None if all_seeded or not confidences else round(sum(confidences) / len(confidences), 3)
    )

    dimensions = {
        "ready": ready,
        "blocker_count": len(blockers),
        "unknown_count": len(unknowns),
        "freshness_oldest_age_seconds": freshness_age_s,
        "evidence_confidence": avg_conf,
        "evidence_sample_size": len(confidences),
        "evidence_all_seeded": all_seeded,
    }
    explanation = {
        "blockers": blockers,
        "unknowns": unknowns,
        "has_rollback_exception": has_rollback_exception,
    }

    conn.execute(
        text(
            """
            INSERT INTO readiness_assessment (
                tenant_id, release_id, computed_at, dimensions, policy_version, explanation
            ) VALUES (
                :t, :rid, :now, CAST(:dims AS jsonb), 'm9-v1', CAST(:expl AS jsonb)
            )
            """
        ),
        {
            "t": tenant_id,
            "rid": release_id,
            "now": now,
            "dims": json.dumps(dimensions, ensure_ascii=False),
            "expl": json.dumps(explanation, ensure_ascii=False),
        },
    )

    prediction = None
    if change_id is not None:
        from services.api.risk_service import record_release_prediction

        prediction = record_release_prediction(
            conn,
            tenant_id=tenant_id,
            release_id=release_id,
            change_id=change_id,
        )

    return {
        "release_id": str(release_id),
        "version_label": rel["version_label"],
        "change_id": str(change_id) if change_id else None,
        "computed_at": now.isoformat(),
        "policy_version": "m9-v1",
        "dimensions": dimensions,
        "blockers": blockers,
        "unknowns": unknowns,
        "rollback": rb,
        "prediction": prediction,
        "approvals": [
            {
                "id": str(a["id"]),
                "approval_type": a["approval_type"],
                "status": a["status"],
                "decided_by": a["decided_by"],
                "decision_reason": a["decision_reason"],
                "decided_at": a["decided_at"].isoformat() if a["decided_at"] else None,
            }
            for a in approvals
        ],
    }


def run_rollback_analysis(
    conn: Connection,
    *,
    tenant_id: UUID,
    release_id: UUID,
    sql_text: str | None,
    items: list[str] | None,
    actor_type: str,
    actor_id: str,
) -> dict[str, Any]:
    rel = (
        conn.execute(
            text("SELECT id, change_id FROM release WHERE id = :id"),
            {"id": release_id},
        )
        .mappings()
        .first()
    )
    if rel is None:
        raise ApiError(ErrorCode.NOT_FOUND, "Release not found")

    analysis = classify_rollback(sql_text=sql_text, items=items)
    payload = analysis.model_dump(mode="json")

    conn.execute(
        text(
            "UPDATE release SET rollback_analysis = CAST(:rb AS jsonb), updated_at = now() "
            "WHERE id = :id"
        ),
        {"id": release_id, "rb": json.dumps(payload, ensure_ascii=False)},
    )

    exception_approval_id = None
    if analysis.requires_rollback_exception:
        existing = conn.execute(
            text(
                "SELECT id FROM approval_request "
                "WHERE release_id = :rid AND approval_type = 'rollback_exception' "
                "AND status IN ('pending', 'approved') LIMIT 1"
            ),
            {"rid": release_id},
        ).scalar_one_or_none()
        if existing is None:
            exception_approval_id = str(
                conn.execute(
                    text(
                        """
                        INSERT INTO approval_request (
                            tenant_id, change_id, release_id, approval_type, reason, status
                        ) VALUES (
                            :t, :chg, :rid, 'rollback_exception', :reason, 'pending'
                        )
                        RETURNING id
                        """
                    ),
                    {
                        "t": tenant_id,
                        "chg": rel["change_id"],
                        "rid": release_id,
                        "reason": (
                            f"{analysis.irreversible_count} irreversible rollback item(s) detected"
                        ),
                    },
                ).scalar_one()
            )
        else:
            exception_approval_id = str(existing)

    _audit.record(
        conn,
        tenant_id=tenant_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action="release.rollback_analyzed",
        target_type="release",
        target_id=str(release_id),
        outcome="success",
        trace_id=get_trace_id(),
        request_id=get_request_id(),
        payload={
            "classification": analysis.classification.value,
            "irreversible_count": analysis.irreversible_count,
            "unknown_count": analysis.unknown_count,
            "exception_approval_id": exception_approval_id,
        },
    )
    return {**payload, "rollback_exception_approval_id": exception_approval_id}
