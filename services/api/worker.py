"""Postgres-backed background worker (`SELECT ... FOR UPDATE SKIP LOCKED`, no Redis).

Runs strictly as the least-privilege `odin_app` role (`NOBYPASSRLS`):
  1. Claims one due job via `odin_claim_next_job(worker_id)`.
  2. Immediately opens a tenant-scoped transaction (`set_config('odin.tenant_id', ...)`).
  3. Processes the job strictly under RLS, with exponential-backoff retries and a
     dead-letter state once `max_attempts` is exhausted.
  4. Periodically runs freshness reconciliation: items past the freshness threshold are
     marked `unknown` (never assumed `fresh`).
"""

import logging
import os
import signal
import socket
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from odin_evidence.audit import AuditWriter
from odin_evidence.redaction import redact_string
from sqlalchemy import Engine, text
from sqlalchemy.engine import Connection

from services.api.admin_routes import handle_installation_uninstall, purge_tenant_data
from services.api.config import get_settings, validate_production_settings
from services.api.db import get_engine, tenant_transaction
from services.api.decisions import (
    evaluate_decision,
    record_observation,
    reevaluate_decisions_for_source,
)
from services.api.governance import freeze_execution
from services.api.graph_service import compute_and_store_change_impact
from services.api.log import configure_logging

log = logging.getLogger("odin.worker")
_audit = AuditWriter()


def compute_job_retry_delay_seconds(attempts: int, base: float = 2.0, cap: float = 300.0) -> float:
    return min(base * (2 ** max(0, attempts - 1)), cap)


def mark_source_stale(
    conn: Connection,
    *,
    tenant_id: UUID,
    source_type: str,
    source_external_id: str,
    event_type: str,
    trace_id: str | None = None,
    request_id: str | None = None,
) -> tuple[list[UUID], list[UUID]]:
    """Mark active Evidence and dependent Changes referencing a source as `stale`."""
    now = datetime.now(UTC)
    reason = f"source_event:{event_type}"

    ev_rows = conn.execute(
        text(
            """
            UPDATE evidence
            SET sync_status = 'stale',
                stale_reason = :reason,
                stale_since = COALESCE(stale_since, :now),
                updated_at = :now
            WHERE source_type = :source_type
              AND source_external_id = :source_external_id
              AND valid_until IS NULL
            RETURNING id
            """
        ),
        {
            "source_type": source_type,
            "source_external_id": source_external_id,
            "reason": reason,
            "now": now,
        },
    ).scalars()
    stale_ev_ids = [UUID(str(eid)) for eid in ev_rows]

    # Mark Changes matching directly OR linked via change_evidence to the stale Evidence.
    chg_rows = conn.execute(
        text(
            """
            UPDATE change
            SET sync_status = 'stale',
                stale_reason = :reason,
                stale_since = COALESCE(stale_since, :now),
                updated_at = :now
            WHERE (source_type = :source_type AND source_external_id = :source_external_id)
               OR id IN (
                   SELECT ce.change_id
                   FROM change_evidence ce
                   WHERE ce.evidence_id = ANY(:ev_ids)
               )
            RETURNING id
            """
        ),
        {
            "source_type": source_type,
            "source_external_id": source_external_id,
            "ev_ids": stale_ev_ids,
            "reason": reason,
            "now": now,
        },
    ).scalars()
    stale_change_ids = [UUID(str(cid)) for cid in chg_rows]

    for chg_id in stale_change_ids:
        _audit.record(
            conn,
            tenant_id=tenant_id,
            actor_type="system",
            actor_id="odin-worker",
            action="sync.marked_stale",
            target_type="change",
            target_id=str(chg_id),
            outcome="success",
            trace_id=trace_id,
            request_id=request_id,
            evidence_ids=stale_ev_ids,
            payload={
                "source_type": source_type,
                "source_external_id": source_external_id,
                "event_type": event_type,
                "stale_evidence_count": len(stale_ev_ids),
            },
        )

    if not stale_change_ids:
        _audit.record(
            conn,
            tenant_id=tenant_id,
            actor_type="system",
            actor_id="odin-worker",
            action="sync.marked_stale",
            target_type="source",
            target_id=f"{source_type}:{source_external_id}",
            outcome="success",
            trace_id=trace_id,
            request_id=request_id,
            evidence_ids=stale_ev_ids,
            payload={
                "source_type": source_type,
                "source_external_id": source_external_id,
                "event_type": event_type,
                "stale_evidence_count": len(stale_ev_ids),
                "stale_change_count": 0,
            },
        )

    return stale_ev_ids, stale_change_ids


def _default_job_handler(
    conn: Connection, tenant_id: UUID, job_type: str, payload: dict[str, Any]
) -> None:
    if job_type == "handle_pre_uninstall":
        handle_installation_uninstall(
            conn,
            tenant_id=tenant_id,
            installation_id=str(payload["installation_id"]),
            actor_type=str(payload.get("actor_type") or "system"),
            actor_id=str(payload.get("actor_id") or payload["installation_id"]),
            grace_period_days=int(payload.get("grace_period_days", 30)),
            trace_id=payload.get("trace_id"),
            request_id=payload.get("request_id"),
        )
        return

    if job_type == "compute_change_impact":
        compute_and_store_change_impact(
            conn,
            tenant_id=tenant_id,
            change_id=UUID(str(payload["change_id"])),
            head_snapshot_id=UUID(str(payload["head_snapshot_id"])),
            base_snapshot_id=(
                UUID(str(payload["base_snapshot_id"])) if payload.get("base_snapshot_id") else None
            ),
            trace_id=payload.get("trace_id"),
            request_id=payload.get("request_id"),
        )
        return

    if job_type == "purge_tenant_data":
        t_status = conn.execute(
            text("SELECT status FROM tenant WHERE id = :t"),
            {"t": tenant_id},
        ).scalar_one_or_none()
        if t_status != "pending_deletion":
            log.info(
                "skipping scheduled purge because tenant is no longer pending_deletion",
                extra={"fields": {"tenant_id": str(tenant_id), "status": t_status}},
            )
            return
        purge_tenant_data(
            conn,
            tenant_id=tenant_id,
            requested_by=str(payload.get("requested_by") or "odin-worker"),
            reason=str(payload.get("reason") or "grace_period_expired"),
        )
        return

    if job_type != "process_source_event":
        raise ValueError(f"Unknown job_type: {job_type}")

    inbox_id = payload.get("inbox_id")
    source_type = str(payload["source_type"])
    source_external_id = str(payload["source_external_id"])
    event_type = str(payload["event_type"])

    mark_source_stale(
        conn,
        tenant_id=tenant_id,
        source_type=source_type,
        source_external_id=source_external_id,
        event_type=event_type,
        trace_id=payload.get("trace_id"),
        request_id=payload.get("request_id"),
    )

    # Record verified event-payload observations ONLY (zero Atlassian API calls).
    status_to = payload.get("status_to")
    if source_type == "jira_issue" and isinstance(status_to, str) and status_to.strip():
        record_observation(
            conn,
            tenant_id=tenant_id,
            source_type="jira_issue",
            source_external_id=source_external_id,
            obs_key="jira_status",
            observed_value={"status": status_to.strip()},
            source_origin="event",
            source_version=payload.get("source_version"),
            observed_at=datetime.now(UTC),
            recorded_by="odin-worker",
        )
    elif source_type == "confluence_page" and payload.get("source_version"):
        record_observation(
            conn,
            tenant_id=tenant_id,
            source_type="confluence_page",
            source_external_id=source_external_id,
            obs_key="source_version",
            observed_value={"source_version": str(payload["source_version"])},
            source_origin="event",
            source_version=str(payload["source_version"]),
            observed_at=datetime.now(UTC),
            recorded_by="odin-worker",
        )

    reevaluate_decisions_for_source(
        conn,
        tenant_id=tenant_id,
        source_type=source_type,
        source_external_id=source_external_id,
        trigger_source="event",
    )

    if inbox_id:
        conn.execute(
            text(
                """
                UPDATE event_inbox
                SET status = 'processed',
                    attempts = attempts + 1,
                    last_error = NULL,
                    updated_at = now()
                WHERE id = :inbox_id
                """
            ),
            {"inbox_id": UUID(str(inbox_id))},
        )


JobHandler = Callable[[Connection, UUID, str, dict[str, Any]], None]


def process_one_job(
    engine: Engine,
    worker_id: str,
    *,
    handler: JobHandler = _default_job_handler,
    retry_base_seconds: float = 2.0,
) -> bool:
    """Claim and process a single due job. Returns True if a job was claimed."""
    with engine.begin() as claim_conn:
        row = (
            claim_conn.execute(
                text("SELECT * FROM odin_claim_next_job(:worker_id)"),
                {"worker_id": worker_id},
            )
            .mappings()
            .first()
        )
    if row is None:
        return False

    job_id = UUID(str(row["job_id"]))
    tenant_id = UUID(str(row["tenant_id"]))
    job_type = str(row["job_type"])
    payload = dict(row["payload"] or {})
    attempts = int(row["attempts"])
    max_attempts = int(row["max_attempts"])

    try:
        with tenant_transaction(engine, tenant_id) as conn:
            handler(conn, tenant_id, job_type, payload)
            conn.execute(
                text(
                    "UPDATE job_queue SET status = 'completed', last_error = NULL, "
                    "updated_at = now() WHERE id = :id"
                ),
                {"id": job_id},
            )
        log.info(
            "job completed",
            extra={
                "fields": {
                    "job_id": str(job_id),
                    "tenant_id": str(tenant_id),
                    "job_type": job_type,
                    "attempts": attempts,
                }
            },
        )
    except Exception as exc:  # noqa: BLE001 - worker must retry / dead-letter cleanly
        err_msg = redact_string(f"{type(exc).__name__}: {exc}")[:500]
        is_dead = attempts >= max_attempts
        next_status = "dead_letter" if is_dead else "queued"
        delay = compute_job_retry_delay_seconds(attempts, base=retry_base_seconds)

        with tenant_transaction(engine, tenant_id) as conn:
            conn.execute(
                text(
                    """
                    UPDATE job_queue
                    SET status = :status,
                        run_after = now() + make_interval(secs => :delay),
                        last_error = :last_error,
                        updated_at = now()
                    WHERE id = :id
                    """
                ),
                {
                    "id": job_id,
                    "status": next_status,
                    "delay": delay,
                    "last_error": err_msg,
                },
            )
            inbox_id = payload.get("inbox_id")
            if inbox_id:
                conn.execute(
                    text(
                        """
                        UPDATE event_inbox
                        SET status = :status,
                            attempts = attempts + 1,
                            last_error = :last_error,
                            updated_at = now()
                        WHERE id = :inbox_id
                        """
                    ),
                    {
                        "inbox_id": UUID(str(inbox_id)),
                        "status": "dead_letter" if is_dead else "pending",
                        "last_error": err_msg,
                    },
                )
            if is_dead:
                _audit.record(
                    conn,
                    tenant_id=tenant_id,
                    actor_type="system",
                    actor_id=worker_id,
                    action="worker.job.dead_letter",
                    target_type="job",
                    target_id=str(job_id),
                    outcome="failed",
                    trace_id=payload.get("trace_id"),
                    request_id=payload.get("request_id"),
                    payload={"job_type": job_type, "attempts": attempts, "error": err_msg},
                )
        log.warning(
            "job failed",
            extra={
                "fields": {
                    "job_id": str(job_id),
                    "tenant_id": str(tenant_id),
                    "status": next_status,
                    "attempts": attempts,
                }
            },
        )
    return True


def reconcile_freshness_once(engine: Engine, *, stale_after_seconds: int) -> int:
    """Mark items past the freshness threshold as `unknown` (never assume fresh)."""
    with engine.begin() as list_conn:
        tenant_ids = [
            UUID(str(tid))
            for tid in list_conn.execute(
                text("SELECT tenant_id FROM odin_list_active_tenants()")
            ).scalars()
        ]

    cutoff = datetime.now(UTC) - timedelta(seconds=stale_after_seconds)
    total_updated = 0
    for tenant_id in tenant_ids:
        with tenant_transaction(engine, tenant_id) as conn:
            c_res = conn.execute(
                text(
                    """
                    UPDATE change
                    SET sync_status = 'unknown',
                        updated_at = now()
                    WHERE sync_status = 'fresh'
                      AND (last_verified_at IS NULL OR last_verified_at < :cutoff)
                    """
                ),
                {"cutoff": cutoff},
            )
            e_res = conn.execute(
                text(
                    """
                    UPDATE evidence
                    SET sync_status = 'unknown',
                        updated_at = now()
                    WHERE valid_until IS NULL
                      AND sync_status = 'fresh'
                      AND (last_verified_at IS NULL OR last_verified_at < :cutoff)
                    """
                ),
                {"cutoff": cutoff},
            )
            total_updated += int(c_res.rowcount or 0) + int(e_res.rowcount or 0)
            cur_decisions = conn.execute(
                text("SELECT id FROM decision WHERE status = 'current'")
            ).scalars()
            for did in cur_decisions:
                evaluate_decision(
                    conn,
                    tenant_id=tenant_id,
                    decision_id=UUID(str(did)),
                    trigger_source="schedule",
                )
    return total_updated


def sweep_governance_once(engine: Engine, *, heartbeat_timeout_seconds: int) -> tuple[int, int]:
    """Sweep timed-out executions (freeze leases + revoke creds) and expired leases.

    Returns (timed_out_executions, expired_leases).
    """
    with engine.begin() as list_conn:
        tenant_ids = [
            UUID(str(tid))
            for tid in list_conn.execute(
                text("SELECT tenant_id FROM odin_list_active_tenants()")
            ).scalars()
        ]

    now = datetime.now(UTC)
    hb_cutoff = now - timedelta(seconds=heartbeat_timeout_seconds)
    timed_out = 0
    expired_leases = 0

    for tenant_id in tenant_ids:
        with tenant_transaction(engine, tenant_id) as conn:
            stale_exec_ids = [
                UUID(str(eid))
                for eid in conn.execute(
                    text(
                        """
                        SELECT id
                        FROM agent_execution
                        WHERE status = 'running' AND last_heartbeat_at < :cutoff
                        """
                    ),
                    {"cutoff": hb_cutoff},
                ).scalars()
            ]
            for eid in stale_exec_ids:
                freeze_execution(
                    conn,
                    tenant_id=tenant_id,
                    execution_id=eid,
                    new_status="timed_out",
                    reason="heartbeat_timeout",
                    actor_type="system",
                    actor_id="odin-worker",
                )
                timed_out += 1

            exp_res = conn.execute(
                text(
                    """
                    UPDATE lease
                    SET status = 'expired',
                        released_at = COALESCE(released_at, :now),
                        release_reason = COALESCE(release_reason, 'ttl_expired'),
                        updated_at = :now
                    WHERE status IN ('active', 'revoked_frozen')
                      AND expires_at <= :now
                    """
                ),
                {"now": now},
            )
            expired_leases += int(exp_res.rowcount or 0)

    return timed_out, expired_leases


def record_worker_heartbeat(engine: Engine, worker_id: str, *, status: str = "running") -> None:
    """Upsert worker liveness timestamp so `/ready` can verify active worker health."""
    with engine.begin() as conn:
        conn.execute(
            text(
                """
                INSERT INTO worker_heartbeat (worker_id, last_seen_at, status)
                VALUES (:wid, now(), :status)
                ON CONFLICT (worker_id)
                DO UPDATE SET last_seen_at = now(), status = EXCLUDED.status
                """
            ),
            {"wid": worker_id, "status": status},
        )


def main() -> None:
    settings = get_settings()
    validate_production_settings(settings)
    configure_logging(settings.log_level)
    engine = get_engine()
    worker_id = f"{socket.gethostname()}-{os.getpid()}"
    running = True

    def _stop(_sig: int, _frame: Any) -> None:
        nonlocal running
        running = False

    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)

    log.info("worker started", extra={"fields": {"worker_id": worker_id}})
    last_reconcile = 0.0
    last_heartbeat = 0.0

    while running:
        try:
            now_mono = time.monotonic()
            if now_mono - last_heartbeat >= 15.0:
                record_worker_heartbeat(engine, worker_id)
                last_heartbeat = now_mono
            did_work = process_one_job(engine, worker_id)
            now = time.monotonic()
            if now - last_reconcile >= settings.worker_reconcile_interval_seconds:
                updated = reconcile_freshness_once(
                    engine, stale_after_seconds=settings.freshness_stale_after_seconds
                )
                timed_out, expired_leases = sweep_governance_once(
                    engine, heartbeat_timeout_seconds=settings.execution_heartbeat_timeout_seconds
                )
                last_reconcile = now
                if updated or timed_out or expired_leases:
                    log.info(
                        "periodic sweep complete",
                        extra={
                            "fields": {
                                "marked_unknown": updated,
                                "timed_out_executions": timed_out,
                                "expired_leases": expired_leases,
                            }
                        },
                    )
            if not did_work:
                time.sleep(settings.worker_poll_interval_seconds)
        except Exception:  # noqa: BLE001 - keep worker loop alive
            log.exception("worker loop error")
            time.sleep(settings.worker_poll_interval_seconds)

    log.info("worker stopped", extra={"fields": {"worker_id": worker_id}})


if __name__ == "__main__":
    main()
