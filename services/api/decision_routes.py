"""Human-authenticated (FIT ONLY) Decision Drift and Release Readiness endpoints."""

import json
from datetime import UTC, datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from odin_decision_drift import EVALUATOR_REGISTRY
from odin_evidence.audit import AuditWriter
from pydantic import BaseModel, Field
from sqlalchemy import Engine, text

from services.api.auth import ForgeAuth, get_db_engine
from services.api.db import tenant_transaction
from services.api.decisions import (
    capture_condition_baseline,
    compute_readiness,
    evaluate_decision,
    get_decision_detail,
    run_rollback_analysis,
)
from services.api.errors import ApiError, ErrorCode
from services.api.idempotency import (
    compute_request_fingerprint,
    lookup_idempotency,
    require_idempotency_key,
    store_idempotency,
)
from services.api.log import get_request_id, get_trace_id

router = APIRouter()
_audit = AuditWriter()


class ConditionInput(BaseModel):
    key: str = Field(min_length=1, max_length=128)
    type: str = Field(min_length=1, max_length=64)
    params: dict[str, Any] = Field(default_factory=dict)
    required: bool = True
    baseline: dict[str, Any] | None = None


class DecisionCreateRequest(BaseModel):
    verdict: Literal["go", "hold", "risk_accepted"]
    rationale: str = Field(min_length=1, max_length=2000)
    conditions: list[ConditionInput] = Field(default_factory=list)


class DecisionSupersedeRequest(BaseModel):
    if_version: int = Field(ge=1)
    verdict: Literal["go", "hold", "risk_accepted"]
    rationale: str = Field(min_length=1, max_length=2000)
    conditions: list[ConditionInput] = Field(default_factory=list)


class ResolveReassessmentRequest(BaseModel):
    status: Literal["done", "dismissed"]
    resolution_note: str = Field(min_length=1, max_length=500)


class ReleaseConditionInput(BaseModel):
    key: str = Field(min_length=1, max_length=128)
    type: str = Field(min_length=1, max_length=64)
    params: dict[str, Any] = Field(default_factory=dict)
    required: bool = True


class ReleaseCreateRequest(BaseModel):
    change_id: UUID | None = None
    project_key: str | None = Field(default=None, max_length=64)
    version_label: str = Field(min_length=1, max_length=128)
    conditions: list[ReleaseConditionInput] = Field(default_factory=list)


class RollbackAnalysisRequest(BaseModel):
    sql_text: str | None = None
    items: list[str] | None = None


def _validate_condition_types(conditions: list[ConditionInput]) -> None:
    for c in conditions:
        if c.type not in EVALUATOR_REGISTRY:
            raise ApiError(
                ErrorCode.VALIDATION_ERROR,
                f"Unknown condition type '{c.type}'. Supported: {sorted(EVALUATOR_REGISTRY)}",
            )


@router.post("/v1/changes/{change_id}/decisions", status_code=201)
def create_decision(
    change_id: UUID,
    body: DecisionCreateRequest,
    request: Request,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> JSONResponse:
    _validate_condition_types(body.conditions)
    idem_key = require_idempotency_key(request, ctx=ctx, engine=engine, action="decision.create")
    fp = compute_request_fingerprint(
        request.method,
        request.url.path,
        {"change_id": str(change_id), **body.model_dump(mode="json")},
    )

    with tenant_transaction(engine, ctx.tenant_id) as conn:
        replay = lookup_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=idem_key,
            fingerprint=fp,
            ctx=ctx,
            engine=engine,
            action="decision.create",
        )
        if replay is not None:
            return JSONResponse(status_code=replay[0], content=replay[1])

        existing = conn.execute(
            text("SELECT id FROM decision WHERE change_id = :chg AND status = 'current' LIMIT 1"),
            {"chg": change_id},
        ).scalar_one_or_none()
        if existing is not None:
            raise ApiError(
                ErrorCode.VALIDATION_ERROR,
                "A current decision already exists on this Change; "
                "use /v1/decisions/{id}/supersede",
            )

        now = datetime.now(UTC)
        dec_id = conn.execute(
            text(
                """
                INSERT INTO decision (
                    tenant_id, change_id, version, verdict, rationale,
                    decided_by, decided_at, valid_from, status
                ) VALUES (
                    :t, :chg, 1, CAST(:verdict AS decision_verdict_enum), :rationale,
                    :by, :now, :now, 'current'
                )
                RETURNING id
                """
            ),
            {
                "t": ctx.tenant_id,
                "chg": change_id,
                "verdict": body.verdict,
                "rationale": body.rationale,
                "by": ctx.actor_id,
                "now": now,
            },
        ).scalar_one()

        for c in body.conditions:
            baseline = capture_condition_baseline(
                conn,
                change_id=change_id,
                cond_type=c.type,
                params=c.params,
                explicit_baseline=c.baseline,
            )
            conn.execute(
                text(
                    """
                    INSERT INTO decision_condition (
                        tenant_id, decision_id, key, type, params, required, baseline
                    ) VALUES (
                        :t, :did, :key, :type, CAST(:params AS jsonb), :req, CAST(:base AS jsonb)
                    )
                    """
                ),
                {
                    "t": ctx.tenant_id,
                    "did": dec_id,
                    "key": c.key,
                    "type": c.type,
                    "params": json.dumps(c.params, ensure_ascii=False),
                    "req": c.required,
                    "base": json.dumps(baseline, ensure_ascii=False),
                },
            )

        _audit.record(
            conn,
            tenant_id=ctx.tenant_id,
            actor_type=ctx.actor_type,
            actor_id=ctx.actor_id,
            action="decision.created",
            target_type="change",
            target_id=str(change_id),
            outcome="success",
            trace_id=get_trace_id(),
            request_id=get_request_id(),
            payload={
                "decision_id": str(dec_id),
                "version": 1,
                "verdict": body.verdict,
                "condition_count": len(body.conditions),
            },
        )
        evaluate_decision(
            conn,
            tenant_id=ctx.tenant_id,
            decision_id=UUID(str(dec_id)),
            trigger_source="manual",
            now=now,
        )
        detail = get_decision_detail(conn, UUID(str(dec_id)))
        store_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=idem_key,
            fingerprint=fp,
            response_status=201,
            response_body=detail,
        )
        return JSONResponse(status_code=201, content=detail)


@router.post("/v1/decisions/{decision_id}/supersede", status_code=201)
def supersede_decision(
    decision_id: UUID,
    body: DecisionSupersedeRequest,
    request: Request,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> JSONResponse:
    _validate_condition_types(body.conditions)
    idem_key = require_idempotency_key(request, ctx=ctx, engine=engine, action="decision.supersede")
    fp = compute_request_fingerprint(
        request.method,
        request.url.path,
        {"decision_id": str(decision_id), **body.model_dump(mode="json")},
    )

    with tenant_transaction(engine, ctx.tenant_id) as conn:
        replay = lookup_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=idem_key,
            fingerprint=fp,
            ctx=ctx,
            engine=engine,
            action="decision.supersede",
        )
        if replay is not None:
            return JSONResponse(status_code=replay[0], content=replay[1])

        old = (
            conn.execute(
                text(
                    "SELECT id, change_id, version, status FROM decision WHERE id = :id FOR UPDATE"
                ),
                {"id": decision_id},
            )
            .mappings()
            .first()
        )
        if old is None:
            raise ApiError(ErrorCode.NOT_FOUND, "Decision not found")
        if old["status"] != "current" or int(old["version"]) != body.if_version:
            raise ApiError(
                ErrorCode.STALE_FENCING_TOKEN,
                f"Optimistic concurrency mismatch: expected version {old['version']} "
                f"(status={old['status']}), got if_version={body.if_version}",
            )

        now = datetime.now(UTC)
        change_id = UUID(str(old["change_id"]))
        new_version = int(old["version"]) + 1

        conn.execute(
            text("UPDATE decision SET status = 'superseded', valid_until = :now WHERE id = :id"),
            {"id": decision_id, "now": now},
        )
        new_id = conn.execute(
            text(
                """
                INSERT INTO decision (
                    tenant_id, change_id, version, verdict, rationale,
                    decided_by, decided_at, valid_from, supersedes_id, status
                ) VALUES (
                    :t, :chg, :ver, CAST(:verdict AS decision_verdict_enum), :rationale,
                    :by, :now, :now, :sup, 'current'
                )
                RETURNING id
                """
            ),
            {
                "t": ctx.tenant_id,
                "chg": change_id,
                "ver": new_version,
                "verdict": body.verdict,
                "rationale": body.rationale,
                "by": ctx.actor_id,
                "now": now,
                "sup": decision_id,
            },
        ).scalar_one()

        for c in body.conditions:
            baseline = capture_condition_baseline(
                conn,
                change_id=change_id,
                cond_type=c.type,
                params=c.params,
                explicit_baseline=c.baseline,
            )
            conn.execute(
                text(
                    """
                    INSERT INTO decision_condition (
                        tenant_id, decision_id, key, type, params, required, baseline
                    ) VALUES (
                        :t, :did, :key, :type, CAST(:params AS jsonb), :req, CAST(:base AS jsonb)
                    )
                    """
                ),
                {
                    "t": ctx.tenant_id,
                    "did": new_id,
                    "key": c.key,
                    "type": c.type,
                    "params": json.dumps(c.params, ensure_ascii=False),
                    "req": c.required,
                    "base": json.dumps(baseline, ensure_ascii=False),
                },
            )

        # Close any open reassessment tasks on the superseded decision.
        conn.execute(
            text(
                "UPDATE reassessment_task SET status = 'done', resolved_by = :by, "
                "resolved_at = :now, resolution_note = :note, updated_at = :now "
                "WHERE decision_id = :old_id AND status = 'open'"
            ),
            {
                "old_id": decision_id,
                "by": ctx.actor_id,
                "now": now,
                "note": f"Superseded by decision v{new_version} ({new_id})",
            },
        )

        _audit.record(
            conn,
            tenant_id=ctx.tenant_id,
            actor_type=ctx.actor_type,
            actor_id=ctx.actor_id,
            action="decision.superseded",
            target_type="change",
            target_id=str(change_id),
            outcome="success",
            trace_id=get_trace_id(),
            request_id=get_request_id(),
            payload={
                "old_decision_id": str(decision_id),
                "new_decision_id": str(new_id),
                "version": new_version,
                "verdict": body.verdict,
            },
        )
        evaluate_decision(
            conn,
            tenant_id=ctx.tenant_id,
            decision_id=UUID(str(new_id)),
            trigger_source="manual",
            now=now,
        )
        detail = get_decision_detail(conn, UUID(str(new_id)))
        store_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=idem_key,
            fingerprint=fp,
            response_status=201,
            response_body=detail,
        )
        return JSONResponse(status_code=201, content=detail)


@router.get("/v1/changes/{change_id}/decisions")
def get_change_decisions(
    change_id: UUID,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> dict:
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        cur = conn.execute(
            text(
                "SELECT id FROM decision WHERE change_id = :chg AND status = 'current' "
                "ORDER BY version DESC LIMIT 1"
            ),
            {"chg": change_id},
        ).scalar_one_or_none()
        history = (
            conn.execute(
                text(
                    "SELECT id, version, verdict, status, decided_by, decided_at "
                    "FROM decision WHERE change_id = :chg ORDER BY version DESC LIMIT 10"
                ),
                {"chg": change_id},
            )
            .mappings()
            .all()
        )
        return {
            "change_id": str(change_id),
            "current": get_decision_detail(conn, UUID(str(cur))) if cur else None,
            "history": [
                {
                    "id": str(h["id"]),
                    "version": int(h["version"]),
                    "verdict": str(h["verdict"]),
                    "status": h["status"],
                    "decided_by": h["decided_by"],
                    "decided_at": h["decided_at"].isoformat(),
                }
                for h in history
            ],
        }


@router.post("/v1/decisions/{decision_id}/reassess")
def manual_reassess_decision(
    decision_id: UUID,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> dict:
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        evaluate_decision(
            conn,
            tenant_id=ctx.tenant_id,
            decision_id=decision_id,
            trigger_source="manual",
        )
        return get_decision_detail(conn, decision_id)


@router.post("/v1/reassessments/{task_id}/resolve")
def resolve_reassessment(
    task_id: UUID,
    body: ResolveReassessmentRequest,
    request: Request,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> JSONResponse:
    idem_key = require_idempotency_key(
        request, ctx=ctx, engine=engine, action="reassessment.resolve"
    )
    fp = compute_request_fingerprint(
        request.method,
        request.url.path,
        {"task_id": str(task_id), **body.model_dump(mode="json")},
    )
    now = datetime.now(UTC)
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        replay = lookup_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=idem_key,
            fingerprint=fp,
            ctx=ctx,
            engine=engine,
            action="reassessment.resolve",
        )
        if replay is not None:
            return JSONResponse(status_code=replay[0], content=replay[1])

        row = (
            conn.execute(
                text(
                    """
                    UPDATE reassessment_task
                    SET status = :status,
                        resolved_by = :by,
                        resolved_at = :now,
                        resolution_note = :note,
                        updated_at = :now
                    WHERE id = :id
                    RETURNING id, decision_id, status
                    """
                ),
                {
                    "id": task_id,
                    "status": body.status,
                    "by": ctx.actor_id,
                    "now": now,
                    "note": body.resolution_note,
                },
            )
            .mappings()
            .first()
        )
        if row is None:
            raise ApiError(ErrorCode.NOT_FOUND, "Reassessment task not found")

        _audit.record(
            conn,
            tenant_id=ctx.tenant_id,
            actor_type=ctx.actor_type,
            actor_id=ctx.actor_id,
            action="reassessment.resolved",
            target_type="decision",
            target_id=str(row["decision_id"]),
            outcome="success",
            trace_id=get_trace_id(),
            request_id=get_request_id(),
            payload={"task_id": str(task_id), "status": body.status},
        )
        res = {"id": str(task_id), "status": row["status"], "resolved_by": ctx.actor_id}
        store_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=idem_key,
            fingerprint=fp,
            response_status=200,
            response_body=res,
        )
        return JSONResponse(status_code=200, content=res)


@router.post("/v1/releases", status_code=201)
def create_release(
    body: ReleaseCreateRequest,
    request: Request,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> JSONResponse:
    idem_key = require_idempotency_key(request, ctx=ctx, engine=engine, action="release.create")
    fp = compute_request_fingerprint(request.method, request.url.path, body.model_dump(mode="json"))
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        replay = lookup_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=idem_key,
            fingerprint=fp,
            ctx=ctx,
            engine=engine,
            action="release.create",
        )
        if replay is not None:
            return JSONResponse(status_code=replay[0], content=replay[1])

        row = (
            conn.execute(
                text(
                    """
                    INSERT INTO release (
                        tenant_id, change_id, project_key, version_label, status, created_by
                    ) VALUES (:t, :chg, :pk, :ver, 'draft', :by)
                    RETURNING id, change_id, project_key, version_label, status, created_at
                    """
                ),
                {
                    "t": ctx.tenant_id,
                    "chg": body.change_id,
                    "pk": body.project_key,
                    "ver": body.version_label,
                    "by": ctx.actor_id,
                },
            )
            .mappings()
            .one()
        )
        rel_id = row["id"]
        for rc in body.conditions:
            conn.execute(
                text(
                    """
                    INSERT INTO release_condition (
                        tenant_id, release_id, key, type, params, required
                    ) VALUES (:t, :rid, :key, :type, CAST(:params AS jsonb), :req)
                    """
                ),
                {
                    "t": ctx.tenant_id,
                    "rid": rel_id,
                    "key": rc.key,
                    "type": rc.type,
                    "params": json.dumps(rc.params, ensure_ascii=False),
                    "req": rc.required,
                },
            )

        _audit.record(
            conn,
            tenant_id=ctx.tenant_id,
            actor_type=ctx.actor_type,
            actor_id=ctx.actor_id,
            action="release.created",
            target_type="release",
            target_id=str(rel_id),
            outcome="success",
            trace_id=get_trace_id(),
            request_id=get_request_id(),
            payload={"version_label": body.version_label, "change_id": str(body.change_id)},
        )
        res = {
            "id": str(rel_id),
            "change_id": str(row["change_id"]) if row["change_id"] else None,
            "project_key": row["project_key"],
            "version_label": row["version_label"],
            "status": row["status"],
            "created_at": row["created_at"].isoformat(),
        }
        store_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=idem_key,
            fingerprint=fp,
            response_status=201,
            response_body=res,
        )
        return JSONResponse(status_code=201, content=res)


@router.get("/v1/changes/{change_id}/releases")
def list_change_releases(
    change_id: UUID,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> dict:
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        rows = (
            conn.execute(
                text(
                    "SELECT id, version_label, status, created_at FROM release "
                    "WHERE change_id = :chg ORDER BY created_at DESC LIMIT 10"
                ),
                {"chg": change_id},
            )
            .mappings()
            .all()
        )
        items = [
            compute_readiness(conn, tenant_id=ctx.tenant_id, release_id=UUID(str(r["id"])))
            for r in rows
        ]
        return {"change_id": str(change_id), "releases": items}


@router.get("/v1/releases/{release_id}/readiness")
def get_release_readiness(
    release_id: UUID,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> dict:
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        return compute_readiness(conn, tenant_id=ctx.tenant_id, release_id=release_id)


@router.post("/v1/releases/{release_id}/rollback-analysis")
def analyze_release_rollback(
    release_id: UUID,
    body: RollbackAnalysisRequest,
    request: Request,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> JSONResponse:
    idem_key = require_idempotency_key(request, ctx=ctx, engine=engine, action="release.rollback")
    fp = compute_request_fingerprint(
        request.method,
        request.url.path,
        {"release_id": str(release_id), **body.model_dump(mode="json")},
    )
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        replay = lookup_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=idem_key,
            fingerprint=fp,
            ctx=ctx,
            engine=engine,
            action="release.rollback",
        )
        if replay is not None:
            return JSONResponse(status_code=replay[0], content=replay[1])

        res = run_rollback_analysis(
            conn,
            tenant_id=ctx.tenant_id,
            release_id=release_id,
            sql_text=body.sql_text,
            items=body.items,
            actor_type=ctx.actor_type,
            actor_id=ctx.actor_id,
        )
        store_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=idem_key,
            fingerprint=fp,
            response_status=200,
            response_body=res,
        )
        return JSONResponse(status_code=200, content=res)
