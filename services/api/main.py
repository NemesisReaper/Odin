"""ContextGuard backend API. Called by the Forge app through Forge Remote."""

import json
from collections.abc import Iterator
from typing import Annotated
from uuid import UUID

from fastapi import Depends, FastAPI, Query, Request
from fastapi.responses import JSONResponse
from odin_evidence.audit import AuditWriter, verify_chain
from odin_evidence.models import (
    AuditEventRecord,
    AuditTimelinePage,
    ChainVerifyResult,
    ChangeCreate,
    ChangeListResponse,
    ChangeRecord,
    EvidenceCreate,
    EvidenceRecord,
)
from sqlalchemy import Engine, text
from sqlalchemy.engine import Connection

from services.api.auth import ForgeAuth, get_db_engine
from services.api.config import Settings, get_settings
from services.api.db import check_db, tenant_transaction
from services.api.errors import ApiError, ErrorCode, install_error_handlers
from services.api.idempotency import (
    compute_request_fingerprint,
    lookup_idempotency,
    require_idempotency_key,
    store_idempotency,
)
from services.api.log import (
    RequestContextMiddleware,
    configure_logging,
    get_request_id,
    get_trace_id,
)

configure_logging(get_settings().log_level)

app = FastAPI(title="odin-api", version="0.1.0", docs_url=None, redoc_url=None)
app.add_middleware(RequestContextMiddleware)
install_error_handlers(app)

_audit = AuditWriter()


def get_tenant_db(
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> Iterator[Connection]:
    """Open a DB transaction with `odin.tenant_id` set transaction-locally."""
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        yield conn


TenantDB = Annotated[Connection, Depends(get_tenant_db)]


def _row_to_change(row: dict) -> ChangeRecord:
    return ChangeRecord.model_validate(dict(row))


def _row_to_evidence(row: dict) -> EvidenceRecord:
    return EvidenceRecord.model_validate(dict(row))


def _row_to_audit(row: dict) -> AuditEventRecord:
    return AuditEventRecord.model_validate(dict(row))


def _record_failure_audit(
    engine: Engine,
    ctx: ForgeAuth,
    *,
    action: str,
    target_type: str,
    target_id: str,
    outcome: str,
    payload: dict,
) -> None:
    with tenant_transaction(engine, ctx.tenant_id) as audit_conn:
        _audit.record(
            audit_conn,
            tenant_id=ctx.tenant_id,
            actor_type=ctx.actor_type,
            actor_id=ctx.actor_id,
            action=action,
            target_type=target_type,
            target_id=target_id,
            outcome=outcome,
            trace_id=get_trace_id(),
            request_id=get_request_id(),
            payload=payload,
        )


@app.get("/health")
def health() -> JSONResponse:
    """Unauthenticated liveness + dependency check (real DB queries)."""
    db_ok, pgvector = check_db()
    body = {
        "status": "ok" if db_ok and pgvector else "degraded",
        "db": "ok" if db_ok else "error",
        "pgvector": pgvector,
    }
    return JSONResponse(status_code=200 if db_ok else 503, content=body)


@app.get("/v1/whoami")
async def whoami(ctx: ForgeAuth) -> dict:
    """Tenant + app context, taken only from the verified Forge Invocation Token."""
    return {
        "tenant": {
            "id": str(ctx.tenant_id),
            "installation_id": ctx.installation_id,
            "cloud_id": ctx.cloud_id,
            "workspace_id": ctx.workspace_id,
            "site_url": ctx.site_url,
        },
        "app": {
            "id": ctx.app_id,
            "version": ctx.app_version,
            "environment": {"type": ctx.environment_type, "id": ctx.environment_id},
            "module": {"type": ctx.module_type, "key": ctx.module_key},
        },
        "principal": ctx.principal,
    }


@app.post("/v1/changes", response_model=ChangeRecord, status_code=201)
def create_change(
    body: ChangeCreate,
    request: Request,
    ctx: ForgeAuth,
    conn: TenantDB,
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> JSONResponse:
    """Create or return a Change from an unverified source reference (idempotent)."""
    idem_key = require_idempotency_key(request, ctx=ctx, engine=engine, action="change.create")
    fingerprint = compute_request_fingerprint(
        request.method, request.url.path, body.model_dump(mode="json")
    )
    replay = lookup_idempotency(
        conn,
        tenant_id=ctx.tenant_id,
        key=idem_key,
        fingerprint=fingerprint,
        ctx=ctx,
        engine=engine,
        action="change.create",
    )
    if replay is not None:
        status_code, stored_body = replay
        return JSONResponse(status_code=status_code, content=stored_body)

    existing = (
        conn.execute(
            text(
                """
                SELECT id, tenant_id, project_id, repository_id, source_type,
                       source_external_id, source_verified, title, status,
                       created_by, version, created_at, updated_at
                FROM change
                WHERE source_type = :source_type AND source_external_id = :source_external_id
                """
            ),
            {
                "source_type": body.source_type,
                "source_external_id": body.source_external_id,
            },
        )
        .mappings()
        .first()
    )

    if existing is not None:
        record = _row_to_change(existing)
        status_code = 200
        action_name = "change.returned"
    else:
        row = (
            conn.execute(
                text(
                    """
                    INSERT INTO change (
                        tenant_id, project_id, repository_id, source_type,
                        source_external_id, source_verified, title, status, created_by
                    ) VALUES (
                        :tenant_id, :project_id, :repository_id, :source_type,
                        :source_external_id, false, :title, 'open', :created_by
                    )
                    RETURNING id, tenant_id, project_id, repository_id, source_type,
                              source_external_id, source_verified, title, status,
                              created_by, version, created_at, updated_at
                    """
                ),
                {
                    "tenant_id": ctx.tenant_id,
                    "project_id": body.project_id,
                    "repository_id": body.repository_id,
                    "source_type": body.source_type,
                    "source_external_id": body.source_external_id,
                    "title": body.title,
                    "created_by": ctx.actor_id,
                },
            )
            .mappings()
            .one()
        )
        record = _row_to_change(row)
        status_code = 201
        action_name = "change.created"

    _audit.record(
        conn,
        tenant_id=ctx.tenant_id,
        actor_type=ctx.actor_type,
        actor_id=ctx.actor_id,
        action=action_name,
        target_type="change",
        target_id=str(record.id),
        outcome="success",
        trace_id=get_trace_id(),
        request_id=get_request_id(),
        payload={
            "source_type": record.source_type,
            "source_external_id": record.source_external_id,
            "source_verified": record.source_verified,
        },
    )

    response_body = record.model_dump(mode="json")
    store_idempotency(
        conn,
        tenant_id=ctx.tenant_id,
        key=idem_key,
        fingerprint=fingerprint,
        response_status=status_code,
        response_body=response_body,
    )
    return JSONResponse(status_code=status_code, content=response_body)


@app.get("/v1/changes/{change_id}", response_model=ChangeRecord)
def get_change(change_id: UUID, conn: TenantDB) -> ChangeRecord:
    row = (
        conn.execute(
            text(
                """
                SELECT id, tenant_id, project_id, repository_id, source_type,
                       source_external_id, source_verified, title, status,
                       created_by, version, created_at, updated_at
                FROM change
                WHERE id = :change_id
                """
            ),
            {"change_id": change_id},
        )
        .mappings()
        .first()
    )
    if row is None:
        raise ApiError(ErrorCode.NOT_FOUND, "Change not found")
    return _row_to_change(row)


@app.get("/v1/changes", response_model=ChangeListResponse)
def list_changes(
    conn: TenantDB,
    source_external_id: str | None = None,
    source_type: str | None = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ChangeListResponse:
    clauses = ["1=1"]
    params: dict[str, object] = {"limit": limit, "offset": offset}
    if source_external_id is not None:
        clauses.append("source_external_id = :source_external_id")
        params["source_external_id"] = source_external_id
    if source_type is not None:
        clauses.append("source_type = :source_type")
        params["source_type"] = source_type
    where_sql = " AND ".join(clauses)
    rows = conn.execute(
        text(
            f"""
            SELECT id, tenant_id, project_id, repository_id, source_type,
                   source_external_id, source_verified, title, status,
                   created_by, version, created_at, updated_at
            FROM change
            WHERE {where_sql}
            ORDER BY created_at DESC
            LIMIT :limit OFFSET :offset
            """  # noqa: S608 - clauses are static literals
        ),
        params,
    ).mappings()
    return ChangeListResponse(items=[_row_to_change(r) for r in rows])


@app.post("/v1/changes/{change_id}/evidence", response_model=EvidenceRecord, status_code=201)
def attach_evidence(
    change_id: UUID,
    body: EvidenceCreate,
    request: Request,
    ctx: ForgeAuth,
    conn: TenantDB,
    engine: Annotated[Engine, Depends(get_db_engine)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> JSONResponse:
    """Attach validated Evidence (excerpt + hash only) to a Change (idempotent)."""
    idem_key = require_idempotency_key(request, ctx=ctx, engine=engine, action="evidence.attach")
    fingerprint = compute_request_fingerprint(
        request.method, request.url.path, body.model_dump(mode="json")
    )
    replay = lookup_idempotency(
        conn,
        tenant_id=ctx.tenant_id,
        key=idem_key,
        fingerprint=fingerprint,
        ctx=ctx,
        engine=engine,
        action="evidence.attach",
    )
    if replay is not None:
        status_code, stored_body = replay
        return JSONResponse(status_code=status_code, content=stored_body)

    if len(body.excerpt) > settings.evidence_max_excerpt_chars:
        _record_failure_audit(
            engine,
            ctx,
            action="evidence.attach",
            target_type="change",
            target_id=str(change_id),
            outcome="denied",
            payload={
                "reason": "excerpt_too_large",
                "excerpt_length": len(body.excerpt),
                "max_excerpt_chars": settings.evidence_max_excerpt_chars,
            },
        )
        raise ApiError(
            ErrorCode.VALIDATION_ERROR,
            f"Evidence excerpt exceeds maximum length of {settings.evidence_max_excerpt_chars} "
            "characters; store excerpts and hashes, not full documents",
        )

    exists = conn.execute(
        text("SELECT 1 FROM change WHERE id = :change_id"),
        {"change_id": change_id},
    ).first()
    if exists is None:
        _record_failure_audit(
            engine,
            ctx,
            action="evidence.attach",
            target_type="change",
            target_id=str(change_id),
            outcome="failed",
            payload={"reason": "change_not_found"},
        )
        raise ApiError(ErrorCode.NOT_FOUND, "Change not found")

    row = (
        conn.execute(
            text(
                """
                INSERT INTO evidence (
                    tenant_id, project_id, source_type, source_external_id,
                    source_url, source_version, content_hash, excerpt,
                    observed_at, valid_from, valid_until, evidence_type,
                    confidence, provenance, access_scope
                ) VALUES (
                    :tenant_id, :project_id, :source_type, :source_external_id,
                    :source_url, :source_version, :content_hash, :excerpt,
                    :observed_at, :valid_from, :valid_until,
                    CAST(:evidence_type AS evidence_type_enum),
                    :confidence, CAST(:provenance AS jsonb), :access_scope
                )
                RETURNING id, tenant_id, project_id, source_type, source_external_id,
                          source_url, source_version, content_hash, excerpt,
                          observed_at, valid_from, valid_until, evidence_type,
                          confidence, provenance, access_scope, created_at, updated_at
                """
            ),
            {
                "tenant_id": ctx.tenant_id,
                "project_id": body.project_id,
                "source_type": body.source_type,
                "source_external_id": body.source_external_id,
                "source_url": body.source_url,
                "source_version": body.source_version,
                "content_hash": body.content_hash,
                "excerpt": body.excerpt,
                "observed_at": body.observed_at,
                "valid_from": body.valid_from,
                "valid_until": body.valid_until,
                "evidence_type": body.evidence_type.value,
                "confidence": body.confidence,
                "provenance": json.dumps(body.provenance, ensure_ascii=False),
                "access_scope": body.access_scope,
            },
        )
        .mappings()
        .one()
    )
    record = _row_to_evidence(row)

    conn.execute(
        text(
            "INSERT INTO change_evidence (tenant_id, change_id, evidence_id) "
            "VALUES (:tenant_id, :change_id, :evidence_id)"
        ),
        {
            "tenant_id": ctx.tenant_id,
            "change_id": change_id,
            "evidence_id": record.id,
        },
    )

    _audit.record(
        conn,
        tenant_id=ctx.tenant_id,
        actor_type=ctx.actor_type,
        actor_id=ctx.actor_id,
        action="evidence.attached",
        target_type="change",
        target_id=str(change_id),
        outcome="success",
        trace_id=get_trace_id(),
        request_id=get_request_id(),
        evidence_ids=[record.id],
        payload={
            "evidence_id": str(record.id),
            "evidence_type": record.evidence_type.value,
            "source_type": record.source_type,
            "source_external_id": record.source_external_id,
            "content_hash": record.content_hash,
        },
    )

    response_body = record.model_dump(mode="json")
    store_idempotency(
        conn,
        tenant_id=ctx.tenant_id,
        key=idem_key,
        fingerprint=fingerprint,
        response_status=201,
        response_body=response_body,
    )
    return JSONResponse(status_code=201, content=response_body)


@app.get("/v1/changes/{change_id}/audit", response_model=AuditTimelinePage)
def get_change_audit(
    change_id: UUID,
    conn: TenantDB,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> AuditTimelinePage:
    total = int(
        conn.execute(
            text(
                "SELECT COUNT(*) FROM audit_event "
                "WHERE target_type = 'change' AND target_id = :target_id"
            ),
            {"target_id": str(change_id)},
        ).scalar_one()
    )
    rows = conn.execute(
        text(
            """
            SELECT id, tenant_id, seq, actor_type, actor_id, action,
                   target_type, target_id, outcome, trace_id, request_id,
                   evidence_ids, payload, prev_hash, hash, created_at
            FROM audit_event
            WHERE target_type = 'change' AND target_id = :target_id
            ORDER BY seq DESC
            LIMIT :limit OFFSET :offset
            """
        ),
        {"target_id": str(change_id), "limit": limit, "offset": offset},
    ).mappings()
    return AuditTimelinePage(
        items=[_row_to_audit(r) for r in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@app.get("/v1/audit/verify", response_model=ChainVerifyResult)
def audit_verify(ctx: ForgeAuth, conn: TenantDB) -> ChainVerifyResult:
    """Verify the caller tenant's audit hash chain."""
    return verify_chain(conn, ctx.tenant_id)
