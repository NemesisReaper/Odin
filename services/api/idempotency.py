"""Tenant-scoped idempotency support for mutating API endpoints."""

import hashlib
import json
from typing import Any
from uuid import UUID

from fastapi import Request
from odin_evidence.audit import AuditWriter, canonical_json
from sqlalchemy import Engine, text
from sqlalchemy.engine import Connection

from services.api.auth import ForgeContext
from services.api.db import tenant_transaction
from services.api.errors import ApiError, ErrorCode
from services.api.log import get_request_id, get_trace_id

_audit_writer = AuditWriter()


def require_idempotency_key(
    request: Request,
    *,
    ctx: ForgeContext,
    engine: Engine,
    action: str,
) -> str:
    key = (request.headers.get("idempotency-key") or "").strip()
    if not key or len(key) > 256:
        with tenant_transaction(engine, ctx.tenant_id) as audit_conn:
            _audit_writer.record(
                audit_conn,
                tenant_id=ctx.tenant_id,
                actor_type=ctx.actor_type,
                actor_id=ctx.actor_id,
                action=action,
                target_type="idempotency_key",
                target_id="missing",
                outcome="denied",
                trace_id=get_trace_id(),
                request_id=get_request_id(),
                payload={"reason": "missing_or_invalid_idempotency_key", "path": request.url.path},
            )
        raise ApiError(
            ErrorCode.VALIDATION_ERROR,
            "Idempotency-Key header is required (1-256 characters)",
        )
    return key


def compute_request_fingerprint(method: str, path: str, body: dict[str, Any]) -> str:
    canonical = canonical_json({"method": method.upper(), "path": path, "body": body})
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def lookup_idempotency(
    conn: Connection,
    *,
    tenant_id: UUID,
    key: str,
    fingerprint: str,
    ctx: ForgeContext,
    engine: Engine,
    action: str,
) -> tuple[int, dict[str, Any]] | None:
    """Return (status, body) on replay, None on first sight, or raise IDEMPOTENCY_CONFLICT."""
    # Serialize concurrent identical idempotency keys within the tenant.
    conn.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:lock_key, 0))"),
        {"lock_key": f"idem:{tenant_id}:{key}"},
    )
    row = (
        conn.execute(
            text(
                "SELECT request_fingerprint, response_status, response_body "
                "FROM idempotency_key WHERE tenant_id = :tenant_id AND key = :key"
            ),
            {"tenant_id": tenant_id, "key": key},
        )
        .mappings()
        .first()
    )
    if row is None:
        return None
    if row["request_fingerprint"] != fingerprint:
        with tenant_transaction(engine, ctx.tenant_id) as audit_conn:
            _audit_writer.record(
                audit_conn,
                tenant_id=ctx.tenant_id,
                actor_type=ctx.actor_type,
                actor_id=ctx.actor_id,
                action=f"{action}.idempotency_conflict",
                target_type="idempotency_key",
                target_id=key,
                outcome="denied",
                trace_id=get_trace_id(),
                request_id=get_request_id(),
                payload={"key": key},
            )
        raise ApiError(
            ErrorCode.IDEMPOTENCY_CONFLICT,
            "Idempotency-Key already used with a different request payload",
        )
    return int(row["response_status"]), dict(row["response_body"])


def store_idempotency(
    conn: Connection,
    *,
    tenant_id: UUID,
    key: str,
    fingerprint: str,
    response_status: int,
    response_body: dict[str, Any],
) -> None:
    conn.execute(
        text(
            """
            INSERT INTO idempotency_key (
                tenant_id, key, request_fingerprint, response_status, response_body
            ) VALUES (
                :tenant_id, :key, :request_fingerprint, :response_status,
                CAST(:response_body AS jsonb)
            )
            """
        ),
        {
            "tenant_id": tenant_id,
            "key": key,
            "request_fingerprint": fingerprint,
            "response_status": response_status,
            "response_body": json.dumps(response_body, ensure_ascii=False),
        },
    )
