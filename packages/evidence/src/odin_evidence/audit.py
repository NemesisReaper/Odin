"""Tamper-evident per-tenant audit trail (append-only, SHA-256 hash chain)."""

import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import text
from sqlalchemy.engine import Connection

from odin_evidence.models import AuditEventRecord, ChainVerifyResult
from odin_evidence.redaction import redact_dict

GENESIS_PREV_HASH = "0" * 64


def format_timestamp(dt: datetime) -> str:
    """Fixed UTC ISO-8601 microsecond timestamp used in canonical event hashing."""
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def canonical_json(obj: Any) -> str:
    """Deterministic canonical JSON: sorted keys, no whitespace, UTF-8."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def build_hash_fields(
    *,
    event_id: UUID,
    tenant_id: UUID,
    seq: int,
    actor_type: str,
    actor_id: str,
    action: str,
    target_type: str,
    target_id: str,
    outcome: str,
    trace_id: str | None,
    request_id: str | None,
    evidence_ids: Sequence[UUID],
    payload: Mapping[str, Any],
    created_at: datetime,
) -> dict[str, Any]:
    return {
        "id": str(event_id),
        "tenant_id": str(tenant_id),
        "seq": seq,
        "actor_type": actor_type,
        "actor_id": actor_id,
        "action": action,
        "target_type": target_type,
        "target_id": target_id,
        "outcome": outcome,
        "trace_id": trace_id,
        "request_id": request_id,
        "evidence_ids": [str(eid) for eid in evidence_ids],
        "payload": dict(payload),
        "created_at": format_timestamp(created_at),
    }


def compute_event_hash(prev_hash: str, event_fields: Mapping[str, Any]) -> str:
    material = prev_hash + canonical_json(event_fields)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


class AuditWriter:
    """Single entry point for writing audit_event rows.

    Always redacts payloads before persistence and serializes appends per tenant using a
    transaction-scoped Postgres advisory lock so concurrent writers produce a linear,
    gap-free hash chain.
    """

    def __init__(self, extra_redaction_patterns: Sequence[re.Pattern[str]] = ()) -> None:
        self._extra_patterns = tuple(extra_redaction_patterns)

    def record(
        self,
        conn: Connection,
        *,
        tenant_id: UUID,
        actor_type: str,
        actor_id: str,
        action: str,
        target_type: str,
        target_id: str,
        outcome: str,
        trace_id: str | None = None,
        request_id: str | None = None,
        evidence_ids: Sequence[UUID] = (),
        payload: Mapping[str, Any] | None = None,
    ) -> AuditEventRecord:
        redacted_payload = redact_dict(payload or {}, self._extra_patterns)
        ev_ids = list(evidence_ids)

        # Serialize chain appends per tenant for the duration of the current transaction.
        conn.execute(
            text("SELECT pg_advisory_xact_lock(hashtextextended(:lock_key, 0))"),
            {"lock_key": f"audit_chain:{tenant_id}"},
        )

        head = conn.execute(
            text(
                "SELECT seq, hash FROM audit_event "
                "WHERE tenant_id = :tenant_id ORDER BY seq DESC LIMIT 1"
            ),
            {"tenant_id": tenant_id},
        ).first()

        next_seq = (int(head.seq) + 1) if head is not None else 1
        prev_hash = str(head.hash) if head is not None else GENESIS_PREV_HASH
        event_id = uuid4()
        created_at = datetime.now(UTC)

        fields = build_hash_fields(
            event_id=event_id,
            tenant_id=tenant_id,
            seq=next_seq,
            actor_type=actor_type,
            actor_id=actor_id,
            action=action,
            target_type=target_type,
            target_id=target_id,
            outcome=outcome,
            trace_id=trace_id,
            request_id=request_id,
            evidence_ids=ev_ids,
            payload=redacted_payload,
            created_at=created_at,
        )
        event_hash = compute_event_hash(prev_hash, fields)

        conn.execute(
            text(
                """
                INSERT INTO audit_event (
                    id, tenant_id, seq, actor_type, actor_id, action,
                    target_type, target_id, outcome, trace_id, request_id,
                    evidence_ids, payload, prev_hash, hash, created_at
                ) VALUES (
                    :id, :tenant_id, :seq, :actor_type, :actor_id, :action,
                    :target_type, :target_id, :outcome, :trace_id, :request_id,
                    :evidence_ids, CAST(:payload AS jsonb), :prev_hash, :hash, :created_at
                )
                """
            ),
            {
                "id": event_id,
                "tenant_id": tenant_id,
                "seq": next_seq,
                "actor_type": actor_type,
                "actor_id": actor_id,
                "action": action,
                "target_type": target_type,
                "target_id": target_id,
                "outcome": outcome,
                "trace_id": trace_id,
                "request_id": request_id,
                "evidence_ids": ev_ids,
                "payload": json.dumps(redacted_payload, ensure_ascii=False),
                "prev_hash": prev_hash,
                "hash": event_hash,
                "created_at": created_at,
            },
        )

        return AuditEventRecord(
            id=event_id,
            tenant_id=tenant_id,
            seq=next_seq,
            actor_type=actor_type,
            actor_id=actor_id,
            action=action,
            target_type=target_type,
            target_id=target_id,
            outcome=outcome,
            trace_id=trace_id,
            request_id=request_id,
            evidence_ids=ev_ids,
            payload=redacted_payload,
            prev_hash=prev_hash,
            hash=event_hash,
            created_at=created_at,
        )


def verify_chain(conn: Connection, tenant_id: UUID) -> ChainVerifyResult:
    """Recompute every hash in a tenant's audit chain; report the first broken seq or OK."""
    rows = conn.execute(
        text(
            """
            SELECT id, tenant_id, seq, actor_type, actor_id, action,
                   target_type, target_id, outcome, trace_id, request_id,
                   evidence_ids, payload, prev_hash, hash, created_at
            FROM audit_event
            WHERE tenant_id = :tenant_id
            ORDER BY seq ASC
            """
        ),
        {"tenant_id": tenant_id},
    ).mappings()

    expected_seq = 1
    expected_prev = GENESIS_PREV_HASH
    checked = 0

    for row in rows:
        checked += 1
        seq = int(row["seq"])
        if seq != expected_seq:
            return ChainVerifyResult(
                ok=False,
                tenant_id=tenant_id,
                checked_events=checked,
                broken_seq=seq,
                reason=f"sequence gap: expected {expected_seq}, got {seq}",
            )
        if row["prev_hash"] != expected_prev:
            return ChainVerifyResult(
                ok=False,
                tenant_id=tenant_id,
                checked_events=checked,
                broken_seq=seq,
                reason="prev_hash mismatch",
            )
        fields = build_hash_fields(
            event_id=row["id"],
            tenant_id=row["tenant_id"],
            seq=seq,
            actor_type=row["actor_type"],
            actor_id=row["actor_id"],
            action=row["action"],
            target_type=row["target_type"],
            target_id=row["target_id"],
            outcome=row["outcome"],
            trace_id=row["trace_id"],
            request_id=row["request_id"],
            evidence_ids=list(row["evidence_ids"] or []),
            payload=row["payload"] or {},
            created_at=row["created_at"],
        )
        recomputed = compute_event_hash(row["prev_hash"], fields)
        if recomputed != row["hash"]:
            return ChainVerifyResult(
                ok=False,
                tenant_id=tenant_id,
                checked_events=checked,
                broken_seq=seq,
                reason="hash mismatch",
            )
        expected_prev = row["hash"]
        expected_seq += 1

    return ChainVerifyResult(ok=True, tenant_id=tenant_id, checked_events=checked)
