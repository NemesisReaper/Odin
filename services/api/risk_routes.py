"""Human-authenticated API routes for outcomes, calibration, risk radar, lessons,
change-set review priority, and debt propagation (Step 10).

All endpoints require a verified Forge Invocation Token (human principal). Agent tokens and
ingest tokens are rejected by `verify_forge_invocation_token`.
"""

from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Header
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import text
from sqlalchemy.engine import Engine

from services.api.auth import ForgeAuth, get_db_engine
from services.api.config import Settings, get_settings
from services.api.db import tenant_transaction
from services.api.errors import ApiError, ErrorCode
from services.api.idempotency import (
    compute_request_fingerprint,
    lookup_idempotency,
    store_idempotency,
)
from services.api.risk_service import (
    accept_risk_item,
    approve_lesson_candidate,
    get_calibration_report,
    get_change_set_review_priority,
    get_debt_propagation_report,
    report_release_outcome,
    sync_and_get_risk_radar,
    verify_release_outcome,
)

router = APIRouter(tags=["outcomes-calibration-risk"])


def _require_idem(key: str | None) -> str:
    if not key or not key.strip():
        raise ApiError(ErrorCode.VALIDATION_ERROR, "Missing Idempotency-Key header")
    return key.strip()


class OutcomeCreateBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    outcome_type: Literal["success", "defect", "incident", "rollback", "hotfix"]
    severity: Literal["critical", "high", "medium", "low"] = "medium"
    jira_key: str | None = Field(default=None, max_length=32)
    occurred_at: datetime
    notes: str = Field(default="", max_length=2000)
    supersedes_id: UUID | None = None


class AcceptRiskBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rationale: str = Field(min_length=1, max_length=1000)
    expires_at: datetime


class ApproveLessonBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    component: str | None = Field(default=None, max_length=64)
    rule_id: str | None = Field(default=None, max_length=64)
    supersedes_id: UUID | None = None


class ReviewFeedbackBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    area_key: str = Field(min_length=1, max_length=256)
    action: Literal["not_relevant", "useful", "not_useful"]
    reason: str = Field(default="", max_length=500)


@router.post("/v1/releases/{release_id}/outcomes", status_code=201)
def report_outcome_route(
    release_id: UUID,
    body: OutcomeCreateBody,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> JSONResponse:
    key = _require_idem(idempotency_key)
    fp = compute_request_fingerprint(
        "POST", f"/v1/releases/{release_id}/outcomes", body.model_dump(mode="json")
    )
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        replay = lookup_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=key,
            fingerprint=fp,
            ctx=ctx,
            engine=engine,
            action="outcome.report",
        )
        if replay is not None:
            return JSONResponse(status_code=replay[0], content=replay[1])
        res = report_release_outcome(
            conn,
            tenant_id=ctx.tenant_id,
            release_id=release_id,
            outcome_type=body.outcome_type,
            severity=body.severity,
            occurred_at=body.occurred_at,
            notes=body.notes,
            jira_key=body.jira_key,
            supersedes_id=body.supersedes_id,
            actor_id=ctx.actor_id,
            actor_type=ctx.actor_type,
        )
        store_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=key,
            fingerprint=fp,
            response_status=201,
            response_body=res,
        )
        return JSONResponse(status_code=201, content=res)


@router.post("/v1/outcomes/{outcome_id}/verify")
def verify_outcome_route(
    outcome_id: UUID,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
    settings: Annotated[Settings, Depends(get_settings)],
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> JSONResponse:
    key = _require_idem(idempotency_key)
    fp = compute_request_fingerprint("POST", f"/v1/outcomes/{outcome_id}/verify", {})
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        replay = lookup_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=key,
            fingerprint=fp,
            ctx=ctx,
            engine=engine,
            action="outcome.verify",
        )
        if replay is not None:
            return JSONResponse(status_code=replay[0], content=replay[1])
        res = verify_release_outcome(
            conn,
            tenant_id=ctx.tenant_id,
            outcome_id=outcome_id,
            actor_id=ctx.actor_id,
            actor_type=ctx.actor_type,
            cooloff_seconds=settings.outcome_self_verify_cooloff_seconds,
        )
        store_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=key,
            fingerprint=fp,
            response_status=200,
            response_body=res,
        )
        return JSONResponse(status_code=200, content=res)


@router.get("/v1/calibration")
def calibration_route(
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
    settings: Annotated[Settings, Depends(get_settings)],
    include_seeded: bool = False,
) -> dict:
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        return get_calibration_report(
            conn,
            min_calibration_n=settings.min_calibration_n,
            include_seeded=include_seeded,
        )


@router.get("/v1/changes/{change_id}/risk")
def change_risk_route(
    change_id: UUID,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
    include_sample: bool = False,
) -> dict:
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        return sync_and_get_risk_radar(
            conn,
            tenant_id=ctx.tenant_id,
            change_id=change_id,
            include_sample=include_sample,
        )


@router.get("/v1/risk-items")
def risk_items_route(
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
    change_id: UUID | None = None,
    component: str | None = None,
    release_id: UUID | None = None,
    include_sample: bool = False,
) -> dict:
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        return sync_and_get_risk_radar(
            conn,
            tenant_id=ctx.tenant_id,
            change_id=change_id,
            component=component,
            release_id=release_id,
            include_sample=include_sample,
        )


@router.post("/v1/risk-items/{risk_item_id}/accept")
def accept_risk_route(
    risk_item_id: UUID,
    body: AcceptRiskBody,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> JSONResponse:
    key = _require_idem(idempotency_key)
    fp = compute_request_fingerprint(
        "POST", f"/v1/risk-items/{risk_item_id}/accept", body.model_dump(mode="json")
    )
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        replay = lookup_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=key,
            fingerprint=fp,
            ctx=ctx,
            engine=engine,
            action="risk_item.accept",
        )
        if replay is not None:
            return JSONResponse(status_code=replay[0], content=replay[1])
        res = accept_risk_item(
            conn,
            tenant_id=ctx.tenant_id,
            risk_item_id=risk_item_id,
            rationale=body.rationale,
            expires_at=body.expires_at,
            actor_id=ctx.actor_id,
            actor_type=ctx.actor_type,
        )
        store_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=key,
            fingerprint=fp,
            response_status=200,
            response_body=res,
        )
        return JSONResponse(status_code=200, content=res)


@router.post("/v1/lessons/{candidate_id}/approve")
def approve_lesson_route(
    candidate_id: UUID,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
    body: ApproveLessonBody | None = None,
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> JSONResponse:
    key = _require_idem(idempotency_key)
    payload = body or ApproveLessonBody()
    fp = compute_request_fingerprint(
        "POST", f"/v1/lessons/{candidate_id}/approve", payload.model_dump(mode="json")
    )
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        replay = lookup_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=key,
            fingerprint=fp,
            ctx=ctx,
            engine=engine,
            action="lesson.approve",
        )
        if replay is not None:
            return JSONResponse(status_code=replay[0], content=replay[1])
        res = approve_lesson_candidate(
            conn,
            tenant_id=ctx.tenant_id,
            candidate_id=candidate_id,
            actor_id=ctx.actor_id,
            actor_type=ctx.actor_type,
            component=payload.component,
            rule_id=payload.rule_id,
            supersedes_id=payload.supersedes_id,
        )
        store_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=key,
            fingerprint=fp,
            response_status=200,
            response_body=res,
        )
        return JSONResponse(status_code=200, content=res)


@router.get("/v1/changes/{change_id}/review-priority")
def review_priority_route(
    change_id: UUID,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> dict:
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        return get_change_set_review_priority(conn, tenant_id=ctx.tenant_id, change_id=change_id)


@router.post("/v1/changes/{change_id}/review-priority/feedback", status_code=201)
def review_priority_feedback_route(
    change_id: UUID,
    body: ReviewFeedbackBody,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
    idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
) -> JSONResponse:
    key = _require_idem(idempotency_key)
    fp = compute_request_fingerprint(
        "POST", f"/v1/changes/{change_id}/review-priority/feedback", body.model_dump()
    )
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        replay = lookup_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=key,
            fingerprint=fp,
            ctx=ctx,
            engine=engine,
            action="review_priority.feedback",
        )
        if replay is not None:
            return JSONResponse(status_code=replay[0], content=replay[1])
        row_id = conn.execute(
            text(
                """
                INSERT INTO review_priority_feedback (
                    tenant_id, change_id, area_key, action, reason, actor_id
                ) VALUES (:t, :cid, :ak, :act, :rsn, :by)
                RETURNING id
                """
            ),
            {
                "t": ctx.tenant_id,
                "cid": change_id,
                "ak": body.area_key,
                "act": body.action,
                "rsn": body.reason,
                "by": ctx.actor_id,
            },
        ).scalar_one()
        res = {"id": str(row_id), "area_key": body.area_key, "action": body.action}
        store_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=key,
            fingerprint=fp,
            response_status=201,
            response_body=res,
        )
        return JSONResponse(status_code=201, content=res)


@router.get("/v1/debt-propagation")
def debt_propagation_route(
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
    change_id: UUID | None = None,
) -> dict:
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        return get_debt_propagation_report(conn, change_id=change_id)
