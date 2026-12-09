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

from services.api.config import get_settings
from services.api.db import get_engine, tenant_transaction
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
        next_run = datetime.now(UTC) + timedelta(seconds=delay)

        with tenant_transaction(engine, tenant_id) as conn:
            conn.execute(
                text(
                    """
                    UPDATE job_queue
                    SET status = :status,
                        run_after = :run_after,
                        last_error = :last_error,
                        updated_at = now()
                    WHERE id = :id
                    """
                ),
                {
                    "id": job_id,
                    "status": next_status,
                    "run_after": next_run,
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
    return total_updated


def main() -> None:
    settings = get_settings()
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

    while running:
        try:
            did_work = process_one_job(engine, worker_id)
            now = time.monotonic()
            if now - last_reconcile >= settings.worker_reconcile_interval_seconds:
                updated = reconcile_freshness_once(
                    engine, stale_after_seconds=settings.freshness_stale_after_seconds
                )
                last_reconcile = now
                if updated:
                    log.info("freshness reconciled", extra={"fields": {"marked_unknown": updated}})
            if not did_work:
                time.sleep(settings.worker_poll_interval_seconds)
        except Exception:  # noqa: BLE001 - keep worker loop alive
            log.exception("worker loop error")
            time.sleep(settings.worker_poll_interval_seconds)

    log.info("worker stopped", extra={"fields": {"worker_id": worker_id}})


if __name__ == "__main__":
    main()
