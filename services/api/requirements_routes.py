"""Human-authenticated API routes for requirements, clarifications, and traceability (Step 7).

All endpoints require a verified Forge Invocation Token (human principal). Agent tokens and
ingest tokens are rejected by `verify_forge_invocation_token`. Mutating routes require an
`Idempotency-Key` header.
"""

from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Header
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.engine import Engine

from services.api.auth import ForgeAuth, get_db_engine
from services.api.db import tenant_transaction
from services.api.errors import ApiError, ErrorCode
from services.api.idempotency import (
    compute_request_fingerprint,
    lookup_idempotency,
    store_idempotency,
)
from services.api.requirements_service import (
    compute_change_traceability,
    confirm_implementation_link,
    confirm_intent_snapshot,
    get_change_requirements,
    refresh_requirements_for_change,
    resolve_clarification,
)

router = APIRouter(tags=["requirements-traceability"])


class ResolveClarificationBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["clarified", "dismissed"]
    note: str = Field(min_length=1, max_length=1000)


class ConfirmImplLinkBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    req_id: str = Field(min_length=3, max_length=64)
    target_key: str = Field(min_length=1, max_length=300)
    evidence_file: str | None = Field(default=None, max_length=256)
    line_start: int | None = Field(default=None, ge=1)
    line_end: int | None = Field(default=None, ge=1)


def _require_idempotency_key(key: str | None) -> str:
    if not key or not key.strip():
        raise ApiError(ErrorCode.VALIDATION_ERROR, "Missing Idempotency-Key header")
    return key.strip()


@router.get("/v1/changes/{change_id}/requirements")
def get_requirements_route(
    change_id: UUID,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> dict:
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        return get_change_requirements(conn, tenant_id=ctx.tenant_id, change_id=change_id)


@router.post("/v1/changes/{change_id}/requirements/refresh")
def refresh_requirements_route(
    change_id: UUID,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> JSONResponse:
    key = _require_idempotency_key(idempotency_key)
    fp = compute_request_fingerprint("POST", f"/v1/changes/{change_id}/requirements/refresh", {})
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        replay = lookup_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=key,
            fingerprint=fp,
            ctx=ctx,
            engine=engine,
            action="requirements.refresh",
        )
        if replay is not None:
            return JSONResponse(status_code=replay[0], content=replay[1])
        result = refresh_requirements_for_change(
            conn,
            tenant_id=ctx.tenant_id,
            change_id=change_id,
            actor_id=ctx.actor_id,
            actor_type=ctx.actor_type,
        )
        store_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=key,
            fingerprint=fp,
            response_status=200,
            response_body=result,
        )
        return JSONResponse(status_code=200, content=result)


@router.post("/v1/intent-snapshots/{snapshot_id}/confirm")
def confirm_snapshot_route(
    snapshot_id: UUID,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> JSONResponse:
    key = _require_idempotency_key(idempotency_key)
    fp = compute_request_fingerprint("POST", f"/v1/intent-snapshots/{snapshot_id}/confirm", {})
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        replay = lookup_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=key,
            fingerprint=fp,
            ctx=ctx,
            engine=engine,
            action="intent_snapshot.confirm",
        )
        if replay is not None:
            return JSONResponse(status_code=replay[0], content=replay[1])
        result = confirm_intent_snapshot(
            conn,
            tenant_id=ctx.tenant_id,
            snapshot_id=snapshot_id,
            actor_id=ctx.actor_id,
            actor_type=ctx.actor_type,
        )
        store_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=key,
            fingerprint=fp,
            response_status=200,
            response_body=result,
        )
        return JSONResponse(status_code=200, content=result)


@router.post("/v1/clarifications/{clarification_id}/resolve")
def resolve_clarification_route(
    clarification_id: UUID,
    body: ResolveClarificationBody,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> JSONResponse:
    key = _require_idempotency_key(idempotency_key)
    fp = compute_request_fingerprint(
        "POST",
        f"/v1/clarifications/{clarification_id}/resolve",
        body.model_dump(),
    )
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        replay = lookup_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=key,
            fingerprint=fp,
            ctx=ctx,
            engine=engine,
            action="clarification.resolve",
        )
        if replay is not None:
            return JSONResponse(status_code=replay[0], content=replay[1])
        result = resolve_clarification(
            conn,
            tenant_id=ctx.tenant_id,
            clarification_id=clarification_id,
            status=body.status,
            note=body.note,
            actor_id=ctx.actor_id,
            actor_type=ctx.actor_type,
        )
        store_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=key,
            fingerprint=fp,
            response_status=200,
            response_body=result,
        )
        return JSONResponse(status_code=200, content=result)


@router.get("/v1/changes/{change_id}/traceability")
def get_traceability_route(
    change_id: UUID,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> dict:
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        matrix = compute_change_traceability(conn, tenant_id=ctx.tenant_id, change_id=change_id)
        if matrix is None:
            return {
                "change_id": str(change_id),
                "snapshot_id": None,
                "snapshot_version": None,
                "rows": [],
                "orphan_changes": [],
                "counts": {"traced": 0, "partial": 0, "gap": 0, "ambiguous": 0},
            }
        return matrix


@router.post("/v1/changes/{change_id}/traceability/confirm-impl")
def confirm_impl_link_route(
    change_id: UUID,
    body: ConfirmImplLinkBody,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> JSONResponse:
    key = _require_idempotency_key(idempotency_key)
    fp = compute_request_fingerprint(
        "POST",
        f"/v1/changes/{change_id}/traceability/confirm-impl",
        body.model_dump(),
    )
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        replay = lookup_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=key,
            fingerprint=fp,
            ctx=ctx,
            engine=engine,
            action="trace_link.confirm",
        )
        if replay is not None:
            return JSONResponse(status_code=replay[0], content=replay[1])
        result = confirm_implementation_link(
            conn,
            tenant_id=ctx.tenant_id,
            change_id=change_id,
            req_id=body.req_id,
            target_key=body.target_key,
            evidence_file=body.evidence_file,
            line_start=body.line_start,
            line_end=body.line_end,
            actor_id=ctx.actor_id,
            actor_type=ctx.actor_type,
        )
        store_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=key,
            fingerprint=fp,
            response_status=200,
            response_body=result,
        )
        return JSONResponse(status_code=200, content=result)
