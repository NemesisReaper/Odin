"""Agent execution credential generation and verification (strictly separate from FIT auth).

Raw execution tokens (`odin_exec_<random>`) are returned ONCE at execution creation and
never stored in PostgreSQL, logs, or audit payloads — only their SHA-256 hex digest is
persisted in `agent_credential.token_hash`.

FIT tokens (`eyJ...`) are rejected here; conversely, `odin_exec_...` tokens are rejected
on every human FIT endpoint.
"""

import hashlib
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID

from fastapi import Depends, Request
from odin_evidence.audit import AuditWriter
from odin_policy import TaskContractSpec
from sqlalchemy import Engine, text

from services.api.auth import get_db_engine
from services.api.db import tenant_transaction
from services.api.errors import ApiError, ErrorCode
from services.api.log import bind_log_context, get_request_id, get_trace_id

TOKEN_PREFIX = "odin_exec_"  # noqa: S105 - token format prefix, not a secret
_audit = AuditWriter()


def generate_execution_token() -> tuple[str, str]:
    """Return (raw_token, sha256_hex_hash). Caller must return raw_token once and never store it."""
    raw = TOKEN_PREFIX + secrets.token_urlsafe(32)
    return raw, hash_execution_token(raw)


def hash_execution_token(raw_token: str) -> str:
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class AgentAuthContext:
    tenant_id: UUID
    credential_id: UUID
    execution_id: UUID
    agent_id: UUID
    agent_name: str
    change_id: UUID
    repo: str
    contract_id: UUID
    contract_version: int
    contract: TaskContractSpec
    allowed_tools: tuple[str, ...]
    tool_calls_used: int


def _extract_bearer_token(header: str | None) -> str:
    if not header:
        raise ApiError(ErrorCode.UNAUTHENTICATED, "Missing Authorization header")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise ApiError(ErrorCode.UNAUTHENTICATED, "Authorization header must be 'Bearer <token>'")
    return token.strip()


def authenticate_agent_token(engine: Engine, raw_token: str) -> AgentAuthContext:
    """Authenticate an agent execution token against Postgres and return AgentAuthContext.

    Rejects FIT JWTs, expired/revoked credentials, and non-active executions/agents.
    """
    if not raw_token.startswith(TOKEN_PREFIX):
        raise ApiError(ErrorCode.UNAUTHENTICATED, "Invalid agent execution token")

    token_hash = hash_execution_token(raw_token)
    with engine.begin() as lookup_conn:
        cred = (
            lookup_conn.execute(
                text("SELECT * FROM odin_lookup_agent_credential(:h)"),
                {"h": token_hash},
            )
            .mappings()
            .first()
        )
    if cred is None:
        raise ApiError(ErrorCode.UNAUTHENTICATED, "Unknown or invalid agent credential")

    tenant_id = UUID(str(cred["tenant_id"]))
    execution_id = UUID(str(cred["execution_id"]))
    now = datetime.now(UTC)

    def _audit_auth_denial(reason: str) -> None:
        with tenant_transaction(engine, tenant_id) as err_conn:
            _audit.record(
                err_conn,
                tenant_id=tenant_id,
                actor_type="agent",
                actor_id=str(execution_id),
                action="agent.auth.denied",
                target_type="agent_execution",
                target_id=str(execution_id),
                outcome="denied",
                trace_id=get_trace_id(),
                request_id=get_request_id(),
                payload={"reason": reason},
            )

    if cred["revoked_at"] is not None:
        _audit_auth_denial("credential_revoked")
        raise ApiError(ErrorCode.UNAUTHENTICATED, "Agent credential has been revoked")

    expires_at = cred["expires_at"]
    if expires_at is not None and expires_at <= now:
        _audit_auth_denial("credential_expired")
        raise ApiError(ErrorCode.UNAUTHENTICATED, "Agent credential has expired")

    with tenant_transaction(engine, tenant_id) as conn:
        row = (
            conn.execute(
                text(
                    """
                    SELECT e.id AS execution_id, e.agent_id, e.change_id, e.contract_id,
                           e.contract_version, e.status AS exec_status, e.tool_calls_used,
                           a.name AS agent_name, a.status AS agent_status,
                           tc.repo, tc.allowed_paths, tc.prohibited_paths, tc.allowed_tools,
                           tc.requires_approval_paths, tc.max_tool_calls,
                           tc.max_files_touched, tc.expires_at AS contract_expires_at
                    FROM agent_execution e
                    JOIN agent a ON a.id = e.agent_id AND a.tenant_id = e.tenant_id
                    JOIN task_contract tc ON tc.id = e.contract_id AND tc.tenant_id = e.tenant_id
                    WHERE e.id = :exec_id
                    """
                ),
                {"exec_id": execution_id},
            )
            .mappings()
            .first()
        )

    if row is None:
        raise ApiError(ErrorCode.UNAUTHENTICATED, "Execution not found")
    if row["exec_status"] not in ("pending", "running"):
        _audit_auth_denial(f"execution_{row['exec_status']}")
        raise ApiError(
            ErrorCode.UNAUTHENTICATED,
            f"Execution is not active (status={row['exec_status']})",
        )
    if row["agent_status"] != "active":
        _audit_auth_denial(f"agent_{row['agent_status']}")
        raise ApiError(
            ErrorCode.UNAUTHENTICATED,
            f"Agent is not active (status={row['agent_status']})",
        )

    contract = TaskContractSpec(
        repo=row["repo"],
        allowed_paths=list(row["allowed_paths"] or []),
        prohibited_paths=list(row["prohibited_paths"] or []),
        allowed_tools=list(row["allowed_tools"] or []),
        requires_approval_paths=list(row["requires_approval_paths"] or []),
        max_tool_calls=row["max_tool_calls"],
        max_files_touched=row["max_files_touched"],
        expires_at=row["contract_expires_at"],
    )
    cred_tools = tuple(str(t) for t in (cred["allowed_tools"] or []))

    bind_log_context(
        tenant_id=str(tenant_id),
        execution_id=str(execution_id),
        agent_id=str(row["agent_id"]),
    )
    return AgentAuthContext(
        tenant_id=tenant_id,
        credential_id=UUID(str(cred["credential_id"])),
        execution_id=execution_id,
        agent_id=UUID(str(row["agent_id"])),
        agent_name=str(row["agent_name"]),
        change_id=UUID(str(row["change_id"])),
        repo=str(row["repo"]),
        contract_id=UUID(str(row["contract_id"])),
        contract_version=int(row["contract_version"]),
        contract=contract,
        allowed_tools=cred_tools,
        tool_calls_used=int(row["tool_calls_used"]),
    )


def verify_agent_request(
    request: Request,
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> AgentAuthContext:
    raw = _extract_bearer_token(request.headers.get("authorization"))
    return authenticate_agent_token(engine, raw)


AgentAuth = Annotated[AgentAuthContext, Depends(verify_agent_request)]
