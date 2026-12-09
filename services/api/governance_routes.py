"""Human-authenticated (FIT) and agent-authenticated (execution token) governance routes."""

import json
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse
from odin_evidence.audit import AuditWriter
from pydantic import BaseModel, Field
from sqlalchemy import Engine, text

from services.api.agent_auth import AgentAuth, generate_execution_token
from services.api.auth import ForgeAuth, get_db_engine
from services.api.config import Settings, get_settings
from services.api.db import tenant_transaction
from services.api.decisions import evaluate_decision
from services.api.errors import ApiError, ErrorCode
from services.api.governance import (
    acquire_leases,
    freeze_execution,
    get_change_coordination,
    release_lease,
    renew_lease,
    validate_resource_write,
)
from services.api.idempotency import (
    compute_request_fingerprint,
    lookup_idempotency,
    require_idempotency_key,
    store_idempotency,
)
from services.api.log import get_request_id, get_trace_id

router = APIRouter()
_audit = AuditWriter()


# ---------- Request Models ----------


class AgentRegisterRequest(BaseModel):
    name: str = Field(min_length=1, max_length=128)
    owner: str = Field(min_length=1, max_length=128)
    provider: str | None = Field(default=None, max_length=64)
    model: str | None = Field(default=None, max_length=128)
    environment: str = Field(default="development", max_length=64)
    capability_descriptor: dict = Field(default_factory=dict)


class TaskContractRequest(BaseModel):
    change_id: UUID
    repo: str = Field(min_length=1, max_length=128)
    allowed_paths: list[str] = Field(default_factory=list)
    prohibited_paths: list[str] = Field(default_factory=list)
    allowed_tools: list[str] = Field(
        default_factory=lambda: [
            "acquire_resource_lease",
            "renew_resource_lease",
            "validate_resource_write",
            "release_resource_lease",
            "get_change_context",
            "submit_evidence",
            "request_human_approval",
            "check_decision_validity",
        ]
    )
    requires_approval_paths: list[str] = Field(default_factory=list)
    max_tool_calls: int | None = Field(default=50, ge=1)
    max_files_touched: int | None = Field(default=20, ge=1)
    expires_at: datetime | None = None
    contract_key: UUID | None = None  # Set to amend an existing contract (new immutable version).


class StartExecutionRequest(BaseModel):
    change_id: UUID
    contract_id: UUID
    ttl_seconds: int | None = Field(default=None, ge=10)


class RevokeExecutionRequest(BaseModel):
    reason: str = Field(default="revoked_by_human", min_length=1, max_length=500)


class OverrideReleaseRequest(BaseModel):
    reason: str = Field(min_length=1, max_length=500)


class ApprovalDecisionRequest(BaseModel):
    decision: Literal["approved", "rejected"]
    reason: str = Field(min_length=1, max_length=500)


class LeaseAcquireRequest(BaseModel):
    repo: str = Field(min_length=1, max_length=128)
    resources: list[str] = Field(min_length=1)
    ttl_seconds: int | None = Field(default=None, ge=1)


class LeaseRenewRequest(BaseModel):
    fencing_token: int = Field(ge=1)
    ttl_seconds: int | None = Field(default=None, ge=1)


class LeaseReleaseRequest(BaseModel):
    fencing_token: int = Field(ge=1)


class ValidateWriteRequest(BaseModel):
    lease_id: UUID
    fencing_token: int = Field(ge=1)
    repo: str = Field(min_length=1, max_length=128)
    paths: list[str] = Field(min_length=1)


# ---------- Human-authenticated endpoints (FIT ONLY; agent tokens rejected) ----------


@router.post("/v1/agents", status_code=201)
def register_agent(
    body: AgentRegisterRequest,
    request: Request,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> JSONResponse:
    idem_key = require_idempotency_key(request, ctx=ctx, engine=engine, action="agent.register")
    fp = compute_request_fingerprint(request.method, request.url.path, body.model_dump(mode="json"))
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        replay = lookup_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=idem_key,
            fingerprint=fp,
            ctx=ctx,
            engine=engine,
            action="agent.register",
        )
        if replay is not None:
            return JSONResponse(status_code=replay[0], content=replay[1])

        row = (
            conn.execute(
                text(
                    """
                    INSERT INTO agent (
                        tenant_id, name, owner, provider, model, environment, status, trust_state
                    ) VALUES (
                        :t, :name, :owner, :provider, :model, :env, 'active', 'unrated'
                    )
                    RETURNING id, tenant_id, name, owner, provider, model, environment,
                              status, trust_state, created_at
                    """
                ),
                {
                    "t": ctx.tenant_id,
                    "name": body.name,
                    "owner": body.owner,
                    "provider": body.provider,
                    "model": body.model,
                    "env": body.environment,
                },
            )
            .mappings()
            .one()
        )
        agent_id = row["id"]
        if body.capability_descriptor:
            conn.execute(
                text(
                    "INSERT INTO agent_capability (tenant_id, agent_id, version, descriptor) "
                    "VALUES (:t, :aid, 1, CAST(:desc AS jsonb))"
                ),
                {
                    "t": ctx.tenant_id,
                    "aid": agent_id,
                    "desc": json.dumps(body.capability_descriptor, ensure_ascii=False),
                },
            )

        _audit.record(
            conn,
            tenant_id=ctx.tenant_id,
            actor_type=ctx.actor_type,
            actor_id=ctx.actor_id,
            action="agent.registered",
            target_type="agent",
            target_id=str(agent_id),
            outcome="success",
            trace_id=get_trace_id(),
            request_id=get_request_id(),
            payload={"name": body.name, "owner": body.owner, "trust_state": "unrated"},
        )
        resp_body = {
            "id": str(agent_id),
            "tenant_id": str(ctx.tenant_id),
            "name": row["name"],
            "owner": row["owner"],
            "provider": row["provider"],
            "model": row["model"],
            "environment": row["environment"],
            "status": row["status"],
            "trust_state": row["trust_state"],
            "created_at": row["created_at"].isoformat(),
        }
        store_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=idem_key,
            fingerprint=fp,
            response_status=201,
            response_body=resp_body,
        )
        return JSONResponse(status_code=201, content=resp_body)


@router.post("/v1/task-contracts", status_code=201)
def create_or_amend_task_contract(
    body: TaskContractRequest,
    request: Request,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> JSONResponse:
    idem_key = require_idempotency_key(request, ctx=ctx, engine=engine, action="contract.create")
    fp = compute_request_fingerprint(request.method, request.url.path, body.model_dump(mode="json"))
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        replay = lookup_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=idem_key,
            fingerprint=fp,
            ctx=ctx,
            engine=engine,
            action="contract.create",
        )
        if replay is not None:
            return JSONResponse(status_code=replay[0], content=replay[1])

        if body.contract_key is not None:
            latest = conn.execute(
                text("SELECT MAX(version) FROM task_contract WHERE contract_key = :ck"),
                {"ck": body.contract_key},
            ).scalar_one()
            if latest is None:
                raise ApiError(ErrorCode.NOT_FOUND, "Contract key not found for amendment")
            contract_key = body.contract_key
            version = int(latest) + 1
            amended_by = ctx.actor_id
        else:
            contract_key = uuid4()
            version = 1
            amended_by = None

        row = (
            conn.execute(
                text(
                    """
                    INSERT INTO task_contract (
                        tenant_id, contract_key, version, change_id, repo,
                        allowed_paths, prohibited_paths, allowed_tools,
                        requires_approval_paths, max_tool_calls, max_files_touched,
                        expires_at, created_by, amended_by
                    ) VALUES (
                        :t, :ck, :ver, :chg, :repo,
                        CAST(:allowed AS jsonb), CAST(:prohibited AS jsonb),
                        CAST(:tools AS jsonb), CAST(:approval AS jsonb),
                        :max_calls, :max_files, :exp, :created_by, :amended_by
                    )
                    RETURNING id, contract_key, version, change_id, repo, created_at
                    """
                ),
                {
                    "t": ctx.tenant_id,
                    "ck": contract_key,
                    "ver": version,
                    "chg": body.change_id,
                    "repo": body.repo,
                    "allowed": json.dumps(body.allowed_paths),
                    "prohibited": json.dumps(body.prohibited_paths),
                    "tools": json.dumps(body.allowed_tools),
                    "approval": json.dumps(body.requires_approval_paths),
                    "max_calls": body.max_tool_calls,
                    "max_files": body.max_files_touched,
                    "exp": body.expires_at,
                    "created_by": ctx.actor_id,
                    "amended_by": amended_by,
                },
            )
            .mappings()
            .one()
        )
        _audit.record(
            conn,
            tenant_id=ctx.tenant_id,
            actor_type=ctx.actor_type,
            actor_id=ctx.actor_id,
            action="contract.amended" if amended_by else "contract.created",
            target_type="change",
            target_id=str(body.change_id),
            outcome="success",
            trace_id=get_trace_id(),
            request_id=get_request_id(),
            payload={
                "contract_id": str(row["id"]),
                "contract_key": str(contract_key),
                "version": version,
                "repo": body.repo,
            },
        )
        resp_body = {
            "id": str(row["id"]),
            "contract_key": str(contract_key),
            "version": version,
            "change_id": str(body.change_id),
            "repo": body.repo,
            "amended_by": amended_by,
            "created_at": row["created_at"].isoformat(),
        }
        store_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=idem_key,
            fingerprint=fp,
            response_status=201,
            response_body=resp_body,
        )
        return JSONResponse(status_code=201, content=resp_body)


@router.post("/v1/agents/{agent_id}/executions", status_code=201)
def start_execution(
    agent_id: UUID,
    body: StartExecutionRequest,
    request: Request,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> JSONResponse:
    idem_key = require_idempotency_key(request, ctx=ctx, engine=engine, action="execution.start")
    fp = compute_request_fingerprint(
        request.method,
        request.url.path,
        {"agent_id": str(agent_id), **body.model_dump(mode="json")},
    )
    ttl = body.ttl_seconds or settings.agent_token_default_ttl_seconds
    if ttl > settings.agent_token_max_ttl_seconds:
        raise ApiError(
            ErrorCode.VALIDATION_ERROR,
            f"ttl_seconds must not exceed {settings.agent_token_max_ttl_seconds}",
        )

    with tenant_transaction(engine, ctx.tenant_id) as conn:
        replay = lookup_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=idem_key,
            fingerprint=fp,
            ctx=ctx,
            engine=engine,
            action="execution.start",
        )
        if replay is not None:
            return JSONResponse(status_code=replay[0], content=replay[1])

        agent = (
            conn.execute(
                text("SELECT id, status FROM agent WHERE id = :id"),
                {"id": agent_id},
            )
            .mappings()
            .first()
        )
        if agent is None:
            raise ApiError(ErrorCode.NOT_FOUND, "Agent not found")
        if agent["status"] != "active":
            raise ApiError(ErrorCode.PERMISSION_DENIED, "Agent is not active")

        contract = (
            conn.execute(
                text(
                    "SELECT id, version, repo, change_id, allowed_tools "
                    "FROM task_contract WHERE id = :id"
                ),
                {"id": body.contract_id},
            )
            .mappings()
            .first()
        )
        if contract is None:
            raise ApiError(ErrorCode.NOT_FOUND, "Task contract not found")
        if UUID(str(contract["change_id"])) != body.change_id:
            raise ApiError(ErrorCode.INVALID_SCOPE, "Contract does not match change_id")

        now = datetime.now(UTC)
        expires_at = now + timedelta(seconds=ttl)
        exec_row = (
            conn.execute(
                text(
                    """
                    INSERT INTO agent_execution (
                        tenant_id, agent_id, change_id, contract_id, contract_version,
                        status, last_heartbeat_at, started_at
                    ) VALUES (
                        :t, :aid, :chg, :cid, :cver, 'running', :now, :now
                    )
                    RETURNING id, status, started_at
                    """
                ),
                {
                    "t": ctx.tenant_id,
                    "aid": agent_id,
                    "chg": body.change_id,
                    "cid": body.contract_id,
                    "cver": contract["version"],
                    "now": now,
                },
            )
            .mappings()
            .one()
        )

        raw_token, token_hash = generate_execution_token()
        conn.execute(
            text(
                """
                INSERT INTO agent_credential (
                    tenant_id, execution_id, token_hash, repo, change_id,
                    allowed_tools, expires_at
                ) VALUES (
                    :t, :exec_id, :th, :repo, :chg, CAST(:tools AS jsonb), :exp
                )
                """
            ),
            {
                "t": ctx.tenant_id,
                "exec_id": exec_row["id"],
                "th": token_hash,
                "repo": contract["repo"],
                "chg": body.change_id,
                "tools": json.dumps(list(contract["allowed_tools"] or [])),
                "exp": expires_at,
            },
        )

        _audit.record(
            conn,
            tenant_id=ctx.tenant_id,
            actor_type=ctx.actor_type,
            actor_id=ctx.actor_id,
            action="execution.started",
            target_type="change",
            target_id=str(body.change_id),
            outcome="success",
            trace_id=get_trace_id(),
            request_id=get_request_id(),
            payload={
                "execution_id": str(exec_row["id"]),
                "agent_id": str(agent_id),
                "contract_id": str(body.contract_id),
                "contract_version": int(contract["version"]),
            },
        )

        # Store idempotency response WITHOUT the raw token (raw token is returned ONCE only!).
        stored_body = {
            "id": str(exec_row["id"]),
            "agent_id": str(agent_id),
            "change_id": str(body.change_id),
            "contract_id": str(body.contract_id),
            "contract_version": int(contract["version"]),
            "status": exec_row["status"],
            "expires_at": expires_at.isoformat(),
            "started_at": exec_row["started_at"].isoformat(),
        }
        store_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=idem_key,
            fingerprint=fp,
            response_status=201,
            response_body=stored_body,
        )
        return JSONResponse(
            status_code=201,
            content={**stored_body, "execution_token": raw_token},
        )


@router.post("/v1/executions/{execution_id}/revoke")
def revoke_execution(
    execution_id: UUID,
    body: RevokeExecutionRequest,
    request: Request,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> JSONResponse:
    idem_key = require_idempotency_key(request, ctx=ctx, engine=engine, action="execution.revoke")
    fp = compute_request_fingerprint(
        request.method,
        request.url.path,
        {"execution_id": str(execution_id), **body.model_dump(mode="json")},
    )
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        replay = lookup_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=idem_key,
            fingerprint=fp,
            ctx=ctx,
            engine=engine,
            action="execution.revoke",
        )
        if replay is not None:
            return JSONResponse(status_code=replay[0], content=replay[1])

        result = freeze_execution(
            conn,
            tenant_id=ctx.tenant_id,
            execution_id=execution_id,
            new_status="revoked",
            reason=body.reason,
            actor_type=ctx.actor_type,
            actor_id=ctx.actor_id,
        )
        store_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=idem_key,
            fingerprint=fp,
            response_status=200,
            response_body=result,
        )
        return JSONResponse(status_code=200, content=result)


@router.post("/v1/leases/{lease_id}/override-release")
def override_release_lease(
    lease_id: UUID,
    body: OverrideReleaseRequest,
    request: Request,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> JSONResponse:
    idem_key = require_idempotency_key(request, ctx=ctx, engine=engine, action="lease.override")
    fp = compute_request_fingerprint(
        request.method,
        request.url.path,
        {"lease_id": str(lease_id), **body.model_dump(mode="json")},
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
            action="lease.override",
        )
        if replay is not None:
            return JSONResponse(status_code=replay[0], content=replay[1])

        row = (
            conn.execute(
                text(
                    """
                    UPDATE lease
                    SET status = 'released',
                        released_at = :now,
                        release_reason = :reason,
                        updated_at = :now
                    WHERE id = :id
                    RETURNING id, change_id, resource_path, status
                    """
                ),
                {"id": lease_id, "now": now, "reason": f"human_override:{body.reason}"},
            )
            .mappings()
            .first()
        )
        if row is None:
            raise ApiError(ErrorCode.NOT_FOUND, "Lease not found")

        _audit.record(
            conn,
            tenant_id=ctx.tenant_id,
            actor_type=ctx.actor_type,
            actor_id=ctx.actor_id,
            action="lease.override_released",
            target_type="change",
            target_id=str(row["change_id"]),
            outcome="success",
            trace_id=get_trace_id(),
            request_id=get_request_id(),
            payload={
                "lease_id": str(lease_id),
                "resource_path": row["resource_path"],
                "reason": body.reason,
            },
        )
        res = {"lease_id": str(lease_id), "status": "released", "reason": body.reason}
        store_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=idem_key,
            fingerprint=fp,
            response_status=200,
            response_body=res,
        )
        return JSONResponse(status_code=200, content=res)


@router.get("/v1/changes/{change_id}/coordination")
def change_coordination(
    change_id: UUID,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> dict:
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        return get_change_coordination(conn, change_id)


@router.post("/v1/approvals/{approval_id}/decide")
def decide_approval(
    approval_id: UUID,
    body: ApprovalDecisionRequest,
    request: Request,
    ctx: ForgeAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> JSONResponse:
    idem_key = require_idempotency_key(request, ctx=ctx, engine=engine, action="approval.decide")
    fp = compute_request_fingerprint(
        request.method,
        request.url.path,
        {"approval_id": str(approval_id), **body.model_dump(mode="json")},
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
            action="approval.decide",
        )
        if replay is not None:
            return JSONResponse(status_code=replay[0], content=replay[1])

        row = (
            conn.execute(
                text(
                    """
                    UPDATE approval_request
                    SET status = :status,
                        decided_by = :by,
                        decision_reason = :reason,
                        decided_at = :now,
                        updated_at = :now
                    WHERE id = :id
                    RETURNING id, change_id, execution_id, resource_path, status,
                              decision_id, release_id, approval_type
                    """
                ),
                {
                    "id": approval_id,
                    "status": body.decision,
                    "by": ctx.actor_id,
                    "reason": body.reason,
                    "now": now,
                },
            )
            .mappings()
            .first()
        )
        if row is None:
            raise ApiError(ErrorCode.NOT_FOUND, "Approval request not found")

        if row["decision_id"] is not None:
            evaluate_decision(
                conn,
                tenant_id=ctx.tenant_id,
                decision_id=UUID(str(row["decision_id"])),
                trigger_source="manual",
            )

        _audit.record(
            conn,
            tenant_id=ctx.tenant_id,
            actor_type=ctx.actor_type,
            actor_id=ctx.actor_id,
            action=f"approval.{body.decision}",
            target_type="change",
            target_id=str(row["change_id"]),
            outcome="success",
            trace_id=get_trace_id(),
            request_id=get_request_id(),
            payload={
                "approval_id": str(approval_id),
                "execution_id": str(row["execution_id"]),
                "resource_path": row["resource_path"],
                "reason": body.reason,
            },
        )
        res = {
            "approval_id": str(approval_id),
            "status": row["status"],
            "decided_by": ctx.actor_id,
            "reason": body.reason,
        }
        store_idempotency(
            conn,
            tenant_id=ctx.tenant_id,
            key=idem_key,
            fingerprint=fp,
            response_status=200,
            response_body=res,
        )
        return JSONResponse(status_code=200, content=res)


# ---------- Agent-authenticated endpoints (Execution token ONLY; FIT rejected) ----------


@router.post("/v1/agent/leases/acquire", status_code=201)
def agent_acquire_lease(
    body: LeaseAcquireRequest,
    request: Request,
    ctx: AgentAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> JSONResponse:
    idem_key = (request.headers.get("idempotency-key") or "").strip()
    if not idem_key:
        raise ApiError(ErrorCode.VALIDATION_ERROR, "Idempotency-Key header is required")
    res = acquire_leases(
        engine,
        ctx=ctx,
        settings=settings,
        repo=body.repo,
        resources=body.resources,
        ttl_seconds=body.ttl_seconds,
        idempotency_key=idem_key,
    )
    return JSONResponse(status_code=201, content=res)


@router.post("/v1/agent/leases/{lease_id}/renew")
def agent_renew_lease(
    lease_id: UUID,
    body: LeaseRenewRequest,
    ctx: AgentAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> dict:
    return renew_lease(
        engine,
        ctx=ctx,
        settings=settings,
        lease_id=lease_id,
        fencing_token=body.fencing_token,
        ttl_seconds=body.ttl_seconds,
    )


@router.post("/v1/agent/leases/{lease_id}/release")
def agent_release_lease(
    lease_id: UUID,
    body: LeaseReleaseRequest,
    ctx: AgentAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> dict:
    return release_lease(
        engine,
        ctx=ctx,
        lease_id=lease_id,
        fencing_token=body.fencing_token,
    )


@router.post("/v1/agent/validate-write")
def agent_validate_write(
    body: ValidateWriteRequest,
    ctx: AgentAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> dict:
    return validate_resource_write(
        engine,
        ctx=ctx,
        settings=settings,
        lease_id=body.lease_id,
        fencing_token=body.fencing_token,
        repo=body.repo,
        paths=body.paths,
    )


@router.post("/v1/agent/heartbeat")
def agent_heartbeat(
    ctx: AgentAuth,
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> dict:
    now = datetime.now(UTC)
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        conn.execute(
            text(
                "UPDATE agent_execution SET last_heartbeat_at = :now, updated_at = :now "
                "WHERE id = :id"
            ),
            {"id": ctx.execution_id, "now": now},
        )
    return {"execution_id": str(ctx.execution_id), "last_heartbeat_at": now.isoformat()}
