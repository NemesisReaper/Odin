"""ContextGuard backend API. Called by the Forge app through Forge Remote."""

import json
import time
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager
from typing import Annotated, Any
from uuid import UUID

from fastapi import BackgroundTasks, Depends, FastAPI, Query, Request
from fastapi.responses import JSONResponse, Response
from odin_evidence.audit import AuditWriter, verify_chain
from odin_evidence.models import (
    AuditEventRecord,
    AuditTimelinePage,
    ChainVerifyResult,
    ChangeCreate,
    ChangeEvidenceListResponse,
    ChangeListResponse,
    ChangeRecord,
    EvidenceCreate,
    EvidenceRecord,
    RefreshResult,
    SyncStatusResponse,
)
from sqlalchemy import Engine, text
from sqlalchemy.engine import Connection
from sqlalchemy.exc import OperationalError

from services.api.admin_routes import router as admin_router
from services.api.atlassian import AtlassianClient, HttpAtlassianClient, api_base_urls_from_ctx
from services.api.auth import ForgeAuth, get_db_engine
from services.api.config import Settings, get_settings, validate_production_settings
from services.api.db import tenant_transaction
from services.api.decision_routes import router as decision_router
from services.api.errors import ApiError, ErrorCode, install_error_handlers
from services.api.governance_routes import router as governance_router
from services.api.graph_routes import router as graph_router
from services.api.idempotency import (
    compute_request_fingerprint,
    lookup_idempotency,
    require_idempotency_key,
    store_idempotency,
)
from services.api.inprocess_worker import (
    InProcessWorker,
    notify_inprocess_worker,
    set_active_worker,
)
from services.api.log import (
    RequestContextMiddleware,
    configure_logging,
    get_request_id,
    get_trace_id,
)
from services.api.overview_routes import router as overview_router
from services.api.requirements_routes import router as requirements_router
from services.api.risk_routes import router as risk_router
from services.api.security import SecurityHardeningMiddleware, enforce_tenant_rate_limit, metrics
from services.api.sync_service import (
    get_sync_status,
    ingest_forge_event,
    refresh_change_sources,
)

configure_logging(get_settings().log_level)


@asynccontextmanager
async def _lifespan(_app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    validate_production_settings(settings)
    worker: InProcessWorker | None = None
    if settings.process_role.strip().lower() == "all":
        worker = InProcessWorker(
            get_db_engine(),
            sweep_interval_seconds=settings.sweep_interval_seconds,
            freshness_stale_after_seconds=settings.freshness_stale_after_seconds,
            execution_heartbeat_timeout_seconds=settings.execution_heartbeat_timeout_seconds,
        )
        set_active_worker(worker)
        worker.start()
    try:
        yield
    finally:
        if worker is not None:
            worker.stop()
            set_active_worker(None)


app = FastAPI(
    title="odin-api",
    version="0.5.0",
    docs_url=None,
    redoc_url=None,
    lifespan=_lifespan,
)
app.add_middleware(SecurityHardeningMiddleware)
app.add_middleware(RequestContextMiddleware)
install_error_handlers(app)
app.include_router(admin_router)
app.include_router(governance_router)
app.include_router(decision_router)
app.include_router(graph_router)
app.include_router(overview_router)
app.include_router(requirements_router)
app.include_router(risk_router)

_audit = AuditWriter()


def get_atlassian_client(
    settings: Annotated[Settings, Depends(get_settings)],
) -> AtlassianClient:
    return HttpAtlassianClient(
        call_timeout_seconds=settings.atlassian_call_timeout_seconds,
        max_response_bytes=settings.atlassian_max_response_bytes,
        max_retries=settings.atlassian_max_retries,
    )


def get_tenant_db(
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> Iterator[Connection]:
    """Open a DB transaction with `odin.tenant_id` set transaction-locally."""
    try:
        with tenant_transaction(engine, ctx.tenant_id) as conn:
            yield conn
    except OperationalError as exc:
        raise ApiError(
            ErrorCode.SOURCE_UNAVAILABLE,
            "Database temporarily unavailable; please retry",
        ) from exc


TenantDB = Annotated[Connection, Depends(get_tenant_db)]

_CHANGE_COLS = (
    "id, tenant_id, project_id, repository_id, source_type, source_external_id, "
    "source_verified, title, status, created_by, version, last_verified_at, "
    "source_version, sync_status, stale_reason, stale_since, created_at, updated_at"
)

_EVIDENCE_COLS = (
    "id, tenant_id, project_id, source_type, source_external_id, source_url, "
    "source_version, content_hash, excerpt, observed_at, valid_from, valid_until, "
    "evidence_type, confidence, provenance, access_scope, last_verified_at, "
    "sync_status, stale_reason, stale_since, created_at, updated_at"
)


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


@app.api_route("/health", methods=["GET", "HEAD"])
def health(request: Request) -> Response:
    """Unauthenticated liveness endpoint: NEVER touches Postgres, zero audit/metrics writes."""
    if request.method == "HEAD":
        return Response(status_code=200)
    return JSONResponse(status_code=200, content={"status": "ok"})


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
                f"SELECT {_CHANGE_COLS} FROM change "  # noqa: S608
                "WHERE source_type = :source_type AND source_external_id = :source_external_id"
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
                    f"""
                    INSERT INTO change (
                        tenant_id, project_id, repository_id, source_type,
                        source_external_id, source_verified, title, status, created_by
                    ) VALUES (
                        :tenant_id, :project_id, :repository_id, :source_type,
                        :source_external_id, false, :title, 'open', :created_by
                    )
                    RETURNING {_CHANGE_COLS}
                    """  # noqa: S608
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
            text(f"SELECT {_CHANGE_COLS} FROM change WHERE id = :change_id"),  # noqa: S608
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
            f"SELECT {_CHANGE_COLS} FROM change "  # noqa: S608
            f"WHERE {where_sql} ORDER BY created_at DESC LIMIT :limit OFFSET :offset"
        ),
        params,
    ).mappings()
    return ChangeListResponse(items=[_row_to_change(r) for r in rows])


@app.post("/v1/changes/{change_id}/sources/refresh", response_model=RefreshResult)
async def refresh_sources(
    change_id: UUID,
    request: Request,
    ctx: ForgeAuth,
    conn: TenantDB,
    engine: Annotated[Engine, Depends(get_db_engine)],
    client: Annotated[AtlassianClient, Depends(get_atlassian_client)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> JSONResponse:
    """Fetch authorized Jira + linked Confluence pages (by ID) and write versioned Evidence."""
    enforce_tenant_rate_limit(
        ctx.tenant_id,
        bucket="refresh",
        limit=settings.rate_limit_refresh_per_tenant_per_hour,
        window_seconds=3600.0,
        enabled=settings.rate_limit_enabled,
    )
    idem_key = require_idempotency_key(
        request, ctx=ctx, engine=engine, action="change.sources.refresh"
    )
    fingerprint = compute_request_fingerprint(
        request.method, request.url.path, {"change_id": str(change_id)}
    )
    replay = lookup_idempotency(
        conn,
        tenant_id=ctx.tenant_id,
        key=idem_key,
        fingerprint=fingerprint,
        ctx=ctx,
        engine=engine,
        action="change.sources.refresh",
    )
    if replay is not None:
        status_code, stored_body = replay
        return JSONResponse(status_code=status_code, content=stored_body)

    user_token = request.headers.get("x-forge-oauth-user")
    result = await refresh_change_sources(
        conn,
        engine=engine,
        ctx=ctx,
        change_id=change_id,
        user_token=user_token,
        client=client,
        settings=settings,
    )
    response_body = result.model_dump(mode="json")
    store_idempotency(
        conn,
        tenant_id=ctx.tenant_id,
        key=idem_key,
        fingerprint=fingerprint,
        response_status=200,
        response_body=response_body,
    )
    return JSONResponse(status_code=200, content=response_body)


@app.get("/v1/changes/{change_id}/evidence", response_model=ChangeEvidenceListResponse)
async def list_change_evidence(
    change_id: UUID,
    request: Request,
    ctx: ForgeAuth,
    conn: TenantDB,
    client: Annotated[AtlassianClient, Depends(get_atlassian_client)],
    settings: Annotated[Settings, Depends(get_settings)],
    include_expired: bool = False,
) -> ChangeEvidenceListResponse:
    """List Evidence for a Change with retrieval-time access re-check on excerpts.

    If the caller's user token cannot confirm access to a source, the excerpt is withheld
    and only metadata is returned (`access_verified = false`).
    """
    valid_clause = "" if include_expired else "AND e.valid_until IS NULL"
    rows = (
        conn.execute(
            text(
                f"""
                SELECT e.id, e.tenant_id, e.project_id, e.source_type, e.source_external_id,
                       e.source_url, e.source_version, e.content_hash, e.excerpt,
                       e.observed_at, e.valid_from, e.valid_until, e.evidence_type,
                       e.confidence, e.provenance, e.access_scope, e.last_verified_at,
                       e.sync_status, e.stale_reason, e.stale_since, e.created_at, e.updated_at
                FROM evidence e
                JOIN change_evidence ce ON ce.evidence_id = e.id AND ce.tenant_id = e.tenant_id
                WHERE ce.change_id = :change_id {valid_clause}
                ORDER BY e.observed_at DESC, e.created_at DESC
                """  # noqa: S608
            ),
            {"change_id": change_id},
        )
        .mappings()
        .all()
    )

    user_token = request.headers.get("x-forge-oauth-user")
    jira_base, conf_base = api_base_urls_from_ctx(ctx)
    deadline = time.monotonic() + settings.atlassian_refresh_budget_seconds
    access_cache: dict[tuple[str, str], bool] = {}

    items: list[EvidenceRecord] = []
    for row in rows:
        rec = _row_to_evidence(row)
        if rec.source_type in ("jira_issue", "confluence_page"):
            cache_key = (rec.source_type, rec.source_external_id)
            if cache_key not in access_cache:
                if not user_token:
                    access_cache[cache_key] = False
                else:
                    access_cache[cache_key] = await client.check_source_access(
                        jira_base_url=jira_base,
                        confluence_base_url=conf_base,
                        source_type=rec.source_type,
                        source_external_id=rec.source_external_id,
                        token=user_token,
                        deadline=deadline,
                    )
            if not access_cache[cache_key]:
                rec = rec.model_copy(update={"excerpt": None, "access_verified": False})
        items.append(rec)

    return ChangeEvidenceListResponse(items=items)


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
                f"""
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
                RETURNING {_EVIDENCE_COLS}
                """  # noqa: S608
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


@app.post("/v1/events/forge", status_code=202)
def receive_forge_event(
    body: dict[str, Any],
    ctx: ForgeAuth,
    conn: TenantDB,
    background_tasks: BackgroundTasks,
) -> JSONResponse:
    """Fast-ack Forge Remote event receiver (< 5s): verifies FIT, dedupes, enqueues only."""
    try:
        result = ingest_forge_event(conn, ctx=ctx, body=body)
    except OperationalError as exc:
        raise ApiError(
            ErrorCode.SOURCE_UNAVAILABLE,
            "Database temporarily unavailable; Forge will redeliver",
        ) from exc
    code = 202 if result.get("status") == "enqueued" else 200
    if code == 202:
        background_tasks.add_task(notify_inprocess_worker)
    return JSONResponse(status_code=code, content=result)


@app.get("/v1/sync/status", response_model=SyncStatusResponse)
def sync_status(conn: TenantDB, change_id: UUID | None = None) -> SyncStatusResponse:
    """Connector health and counts of fresh/stale/unknown/error items (optionally per Change)."""
    return get_sync_status(conn, change_id=change_id)


@app.get("/v1/audit/verify", response_model=ChainVerifyResult)
def audit_verify(ctx: ForgeAuth, conn: TenantDB) -> ChainVerifyResult:
    """Verify the caller tenant's audit hash chain."""
    res = verify_chain(conn, ctx.tenant_id)
    metrics.record_audit_verify_result(ok=res.ok)
    return res
