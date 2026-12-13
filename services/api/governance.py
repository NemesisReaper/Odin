"""Lease service, execution recovery/freeze, deterministic anomaly rules, and approvals.

Shared by both FastAPI governance endpoints (`services/api/governance_routes.py`) and
the MCP server (`services/mcp-server/`).
"""

import random
import time
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID

from odin_evidence.audit import AuditWriter
from odin_policy import (
    InvalidResourcePathError,
    PolicyAction,
    evaluate_task_contract,
    normalize_relative_path,
    normalize_resource_path,
    paths_overlap,
)
from sqlalchemy import Engine, text
from sqlalchemy.engine import Connection
from sqlalchemy.exc import DBAPIError

from services.api.agent_auth import AgentAuthContext
from services.api.config import Settings
from services.api.db import set_tenant_context, tenant_transaction
from services.api.errors import ApiError, ErrorCode
from services.api.idempotency import compute_request_fingerprint, store_idempotency
from services.api.log import get_request_id, get_trace_id

_audit = AuditWriter()


def record_policy_decision(
    conn: Connection,
    *,
    tenant_id: UUID,
    execution_id: UUID,
    change_id: UUID | None,
    tool: str,
    target: str,
    allow: bool,
    code: str,
    rule_id: str,
    reason: str,
    trace_id: str | None = None,
) -> UUID:
    dec_id = conn.execute(
        text(
            """
            INSERT INTO policy_decision (
                tenant_id, execution_id, change_id, tool, target,
                decision, code, rule_id, reason, trace_id
            ) VALUES (
                :tenant_id, :execution_id, :change_id, :tool, :target,
                :decision, :code, :rule_id, :reason, :trace_id
            )
            RETURNING id
            """
        ),
        {
            "tenant_id": tenant_id,
            "execution_id": execution_id,
            "change_id": change_id,
            "tool": tool,
            "target": target,
            "decision": "allow" if allow else "deny",
            "code": code,
            "rule_id": rule_id,
            "reason": reason,
            "trace_id": trace_id or get_trace_id(),
        },
    ).scalar_one()
    return UUID(str(dec_id))


def freeze_execution(
    conn: Connection,
    *,
    tenant_id: UUID,
    execution_id: UUID,
    new_status: str,
    reason: str,
    actor_type: str,
    actor_id: str,
) -> dict[str, Any]:
    """Revoke/suspend/timeout an execution, invalidate credentials, freeze active leases."""
    now = datetime.now(UTC)
    exec_row = (
        conn.execute(
            text(
                """
                UPDATE agent_execution
                SET status = :status,
                    ended_at = COALESCE(ended_at, :now),
                    reason = :reason,
                    updated_at = :now
                WHERE id = :execution_id
                RETURNING id, change_id, status, ended_at, reason
                """
            ),
            {
                "execution_id": execution_id,
                "status": new_status,
                "reason": reason,
                "now": now,
            },
        )
        .mappings()
        .first()
    )
    if exec_row is None:
        raise ApiError(ErrorCode.NOT_FOUND, "Execution not found")

    conn.execute(
        text(
            """
            UPDATE agent_credential
            SET revoked_at = COALESCE(revoked_at, :now),
                updated_at = :now
            WHERE execution_id = :execution_id
            """
        ),
        {"execution_id": execution_id, "now": now},
    )

    frozen_ids = [
        str(lid)
        for lid in conn.execute(
            text(
                """
                UPDATE lease
                SET status = 'revoked_frozen',
                    release_reason = :reason,
                    updated_at = :now
                WHERE owner_execution_id = :execution_id
                  AND status = 'active'
                  AND expires_at > :now
                RETURNING id
                """
            ),
            {"execution_id": execution_id, "reason": reason, "now": now},
        ).scalars()
    ]

    _audit.record(
        conn,
        tenant_id=tenant_id,
        actor_type=actor_type,
        actor_id=actor_id,
        action=f"execution.{new_status}",
        target_type="change",
        target_id=str(exec_row["change_id"]),
        outcome="success",
        trace_id=get_trace_id(),
        request_id=get_request_id(),
        payload={
            "execution_id": str(execution_id),
            "new_status": new_status,
            "reason": reason,
            "frozen_lease_ids": frozen_ids,
        },
    )

    return {
        "execution_id": str(execution_id),
        "status": new_status,
        "reason": reason,
        "frozen_lease_ids": frozen_ids,
    }


def _record_denial_and_check_anomaly(
    engine: Engine,
    ctx: AgentAuthContext,
    settings: Settings,
    *,
    tool: str,
    target: str,
    code: str,
    rule_id: str,
    reason: str,
) -> None:
    """Persist policy_decision + audit_event on denial; auto-suspend if N denials in window."""
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        record_policy_decision(
            conn,
            tenant_id=ctx.tenant_id,
            execution_id=ctx.execution_id,
            change_id=ctx.change_id,
            tool=tool,
            target=target,
            allow=False,
            code=code,
            rule_id=rule_id,
            reason=reason,
        )
        _audit.record(
            conn,
            tenant_id=ctx.tenant_id,
            actor_type="agent",
            actor_id=str(ctx.execution_id),
            action=f"policy.denied.{tool}",
            target_type="change",
            target_id=str(ctx.change_id),
            outcome="denied",
            trace_id=get_trace_id(),
            request_id=get_request_id(),
            payload={"tool": tool, "target": target, "code": code, "rule_id": rule_id},
        )

        # Deterministic anomaly rule: N denied attempts in window => suspend + freeze leases.
        cutoff = datetime.now(UTC) - timedelta(seconds=settings.anomaly_window_seconds)
        denial_count = int(
            conn.execute(
                text(
                    """
                    SELECT COUNT(*)
                    FROM policy_decision
                    WHERE execution_id = :exec_id
                      AND decision = 'deny'
                      AND created_at >= :cutoff
                    """
                ),
                {"exec_id": ctx.execution_id, "cutoff": cutoff},
            ).scalar_one()
        )
        if denial_count >= settings.anomaly_max_denials:
            freeze_execution(
                conn,
                tenant_id=ctx.tenant_id,
                execution_id=ctx.execution_id,
                new_status="suspended",
                reason=f"anomaly_repeated_denials:{denial_count}_in_{settings.anomaly_window_seconds}s",
                actor_type="system",
                actor_id="odin-policy-guard",
            )


def _error_code_from_policy(code: str) -> ErrorCode:
    mapping = {
        "permission_denied": ErrorCode.PERMISSION_DENIED,
        "invalid_scope": ErrorCode.INVALID_SCOPE,
        "approval_required": ErrorCode.APPROVAL_REQUIRED,
        "budget_exceeded": ErrorCode.BUDGET_EXCEEDED,
        "contract_expired": ErrorCode.CONTRACT_EXPIRED,
    }
    return mapping.get(code, ErrorCode.PERMISSION_DENIED)


def _has_approved_paths(
    conn: Connection,
    *,
    execution_id: UUID,
    repo: str,
    rel_paths: list[str],
) -> bool:
    if not rel_paths:
        return True
    rows = conn.execute(
        text(
            """
            SELECT resource_path
            FROM approval_request
            WHERE execution_id = :exec_id AND status = 'approved'
            """
        ),
        {"exec_id": execution_id},
    ).scalars()
    approved_canon = list(rows)
    if not approved_canon:
        return False
    for rp in rel_paths:
        canon = normalize_resource_path(repo, rp)
        if not any(paths_overlap(a, canon) for a in approved_canon):
            return False
    return True


def _lease_covers_path(lease_canon: str, target_canon: str) -> bool:
    """True iff target_canon is equal to or a descendant of lease_canon."""
    l_repo, l_rel = lease_canon.split(":", 1)
    t_repo, t_rel = target_canon.split(":", 1)
    if l_repo != t_repo:
        return False
    l_segs = [s for s in l_rel.split("/") if s not in ("**", "*")]
    t_segs = [s for s in t_rel.split("/") if s not in ("**", "*")]
    if not l_segs:
        return True
    return len(t_segs) >= len(l_segs) and t_segs[: len(l_segs)] == l_segs


def acquire_leases(
    engine: Engine,
    *,
    ctx: AgentAuthContext,
    settings: Settings,
    repo: str,
    resources: list[str],
    ttl_seconds: int | None,
    idempotency_key: str,
) -> dict[str, Any]:
    """Acquire exclusive leases atomically (SERIALIZABLE + per-(tenant,repo) advisory lock)."""
    if not resources:
        raise ApiError(ErrorCode.VALIDATION_ERROR, "At least one resource path is required")
    ttl = ttl_seconds or settings.lease_default_ttl_seconds
    if ttl < 1 or ttl > settings.lease_max_ttl_seconds:
        raise ApiError(
            ErrorCode.VALIDATION_ERROR,
            f"ttl_seconds must be between 1 and {settings.lease_max_ttl_seconds}",
        )

    # Server-side normalization (never trust client normalization).
    try:
        norm_rel_paths = [normalize_relative_path(r) for r in resources]
        norm_canon_paths = [normalize_resource_path(repo, r) for r in resources]
        norm_repo = norm_canon_paths[0].split(":", 1)[0]
    except InvalidResourcePathError as exc:
        _record_denial_and_check_anomaly(
            engine,
            ctx,
            settings,
            tool="acquire_resource_lease",
            target=",".join(resources)[:200],
            code="invalid_scope",
            rule_id="path.invalid",
            reason=str(exc),
        )
        raise ApiError(ErrorCode.INVALID_SCOPE, str(exc)) from exc

    # Check approval state + evaluate task contract.
    with tenant_transaction(engine, ctx.tenant_id) as pre_conn:
        is_approved = _has_approved_paths(
            pre_conn, execution_id=ctx.execution_id, repo=norm_repo, rel_paths=norm_rel_paths
        )

    decision = evaluate_task_contract(
        ctx.contract,
        PolicyAction(
            repo=norm_repo,
            tool="acquire_resource_lease",
            paths=norm_rel_paths,
            tool_calls_used=ctx.tool_calls_used,
            files_touched_count=len(norm_rel_paths),
            approved=is_approved,
        ),
    )
    if not decision.allow:
        _record_denial_and_check_anomaly(
            engine,
            ctx,
            settings,
            tool="acquire_resource_lease",
            target=",".join(norm_canon_paths)[:200],
            code=decision.code,
            rule_id=decision.rule_id,
            reason=decision.reason,
        )
        raise ApiError(_error_code_from_policy(decision.code), decision.reason)

    fingerprint = compute_request_fingerprint(
        "POST",
        "/v1/agent/leases/acquire",
        {"repo": norm_repo, "resources": sorted(norm_canon_paths), "ttl_seconds": ttl},
    )

    max_serial_retries = 5
    for attempt in range(max_serial_retries):
        try:
            with engine.connect().execution_options(isolation_level="SERIALIZABLE") as conn:
                with conn.begin():
                    set_tenant_context(conn, ctx.tenant_id)

                    # Per-(tenant, repo) advisory lock makes overlap check + grant atomic.
                    conn.execute(
                        text("SELECT pg_advisory_xact_lock(hashtextextended(:lk, 0))"),
                        {"lk": f"lease:{ctx.tenant_id}:{norm_repo}"},
                    )

                    # Idempotent acquire check.
                    idem_row = (
                        conn.execute(
                            text(
                                "SELECT request_fingerprint, response_body FROM idempotency_key "
                                "WHERE tenant_id = :t AND key = :k"
                            ),
                            {"t": ctx.tenant_id, "k": idempotency_key},
                        )
                        .mappings()
                        .first()
                    )
                    if idem_row is not None:
                        if idem_row["request_fingerprint"] != fingerprint:
                            raise ApiError(
                                ErrorCode.IDEMPOTENCY_CONFLICT,
                                "Idempotency-Key already used with a different lease request",
                            )
                        return dict(idem_row["response_body"])

                    now = datetime.now(UTC)
                    # Check overlap against ALL active or revoked_frozen unexpired leases.
                    existing = (
                        conn.execute(
                            text(
                                """
                                SELECT id, resource_path, owner_execution_id, status, expires_at
                                FROM lease
                                WHERE repo = :repo
                                  AND status IN ('active', 'revoked_frozen')
                                  AND expires_at > :now
                                """
                            ),
                            {"repo": norm_repo, "now": now},
                        )
                        .mappings()
                        .all()
                    )

                    for req_canon in norm_canon_paths:
                        for ex in existing:
                            if paths_overlap(req_canon, ex["resource_path"]):
                                conflict_details = {
                                    "conflicting_lease_id": str(ex["id"]),
                                    "owner_execution_id": str(ex["owner_execution_id"]),
                                    "resource_path": ex["resource_path"],
                                    "status": ex["status"],
                                    "expires_at": ex["expires_at"].isoformat(),
                                }
                                raise ApiError(
                                    ErrorCode.LEASE_CONFLICT,
                                    f"Resource '{req_canon}' overlaps active/frozen lease "
                                    f"'{ex['resource_path']}'",
                                    details=conflict_details,
                                )

                    # Increment repo's monotonic fencing counter.
                    fencing_token = int(
                        conn.execute(
                            text(
                                """
                                INSERT INTO fencing_counter
                                    (tenant_id, repo, current_token, updated_at)
                                VALUES (:t, :repo, 1, :now)
                                ON CONFLICT (tenant_id, repo) DO UPDATE SET
                                    current_token = fencing_counter.current_token + 1,
                                    updated_at = EXCLUDED.updated_at
                                RETURNING current_token
                                """
                            ),
                            {"t": ctx.tenant_id, "repo": norm_repo, "now": now},
                        ).scalar_one()
                    )

                    expires_at = now + timedelta(seconds=ttl)
                    granted: list[dict[str, Any]] = []
                    for req_canon in norm_canon_paths:
                        lid = conn.execute(
                            text(
                                """
                                INSERT INTO lease (
                                    tenant_id, repo, resource_path, mode,
                                    owner_execution_id, change_id, status,
                                    fencing_token, expires_at, acquired_at
                                ) VALUES (
                                    :t, :repo, :res, 'exclusive',
                                    :owner, :chg, 'active',
                                    :ft, :exp, :now
                                )
                                RETURNING id
                                """
                            ),
                            {
                                "t": ctx.tenant_id,
                                "repo": norm_repo,
                                "res": req_canon,
                                "owner": ctx.execution_id,
                                "chg": ctx.change_id,
                                "ft": fencing_token,
                                "exp": expires_at,
                                "now": now,
                            },
                        ).scalar_one()
                        granted.append(
                            {
                                "lease_id": str(lid),
                                "resource_path": req_canon,
                                "fencing_token": fencing_token,
                                "expires_at": expires_at.isoformat(),
                            }
                        )

                    conn.execute(
                        text(
                            "UPDATE agent_execution "
                            "SET tool_calls_used = tool_calls_used + 1, "
                            "    last_heartbeat_at = :now, updated_at = :now "
                            "WHERE id = :id"
                        ),
                        {"id": ctx.execution_id, "now": now},
                    )

                    record_policy_decision(
                        conn,
                        tenant_id=ctx.tenant_id,
                        execution_id=ctx.execution_id,
                        change_id=ctx.change_id,
                        tool="acquire_resource_lease",
                        target=",".join(norm_canon_paths)[:200],
                        allow=True,
                        code="ok",
                        rule_id=decision.rule_id,
                        reason=decision.reason,
                    )
                    _audit.record(
                        conn,
                        tenant_id=ctx.tenant_id,
                        actor_type="agent",
                        actor_id=str(ctx.execution_id),
                        action="lease.acquired",
                        target_type="change",
                        target_id=str(ctx.change_id),
                        outcome="success",
                        trace_id=get_trace_id(),
                        request_id=get_request_id(),
                        payload={
                            "repo": norm_repo,
                            "resources": norm_canon_paths,
                            "fencing_token": fencing_token,
                            "lease_ids": [g["lease_id"] for g in granted],
                        },
                    )

                    result = {
                        "lease_id": granted[0]["lease_id"],
                        "fencing_token": fencing_token,
                        "expires_at": expires_at.isoformat(),
                        "leases": granted,
                    }
                    store_idempotency(
                        conn,
                        tenant_id=ctx.tenant_id,
                        key=idempotency_key,
                        fingerprint=fingerprint,
                        response_status=201,
                        response_body=result,
                    )
                    return result
        except ApiError as exc:
            if exc.code is ErrorCode.LEASE_CONFLICT:
                _record_denial_and_check_anomaly(
                    engine,
                    ctx,
                    settings,
                    tool="acquire_resource_lease",
                    target=",".join(norm_canon_paths)[:200],
                    code="lease_conflict",
                    rule_id="lease.overlap",
                    reason=exc.message,
                )
            raise
        except DBAPIError as exc:
            sqlstate = getattr(exc.orig, "sqlstate", None)
            if sqlstate == "40001" and attempt < max_serial_retries - 1:
                time.sleep(0.01 * (attempt + 1) + random.uniform(0, 0.01))  # noqa: S311
                continue
            if sqlstate == "40001":
                raise ApiError(
                    ErrorCode.RETRYABLE_CONFLICT,
                    "Concurrent lease serialization conflict; please retry",
                ) from exc
            raise

    raise ApiError(ErrorCode.RETRYABLE_CONFLICT, "Lease acquisition exhausted retries")


def renew_lease(
    engine: Engine,
    *,
    ctx: AgentAuthContext,
    settings: Settings,
    lease_id: UUID,
    fencing_token: int,
    ttl_seconds: int | None,
) -> dict[str, Any]:
    ttl = ttl_seconds or settings.lease_default_ttl_seconds
    if ttl < 1 or ttl > settings.lease_max_ttl_seconds:
        raise ApiError(
            ErrorCode.VALIDATION_ERROR,
            f"ttl_seconds must be between 1 and {settings.lease_max_ttl_seconds}",
        )

    now = datetime.now(UTC)
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        row = (
            conn.execute(
                text(
                    "SELECT id, repo, resource_path, owner_execution_id, status, "
                    "fencing_token, expires_at FROM lease WHERE id = :id FOR UPDATE"
                ),
                {"id": lease_id},
            )
            .mappings()
            .first()
        )
        if row is None:
            raise ApiError(ErrorCode.NOT_FOUND, "Lease not found")
        if UUID(str(row["owner_execution_id"])) != ctx.execution_id:
            err = ApiError(ErrorCode.PERMISSION_DENIED, "Lease belongs to another execution")
            raise err
        if row["status"] != "active" or row["expires_at"] <= now:
            raise ApiError(
                ErrorCode.STALE_FENCING_TOKEN, "Lease is no longer active or has expired"
            )
        if int(row["fencing_token"]) != fencing_token:
            raise ApiError(
                ErrorCode.STALE_FENCING_TOKEN, "Fencing token does not match current lease"
            )

        new_exp = now + timedelta(seconds=ttl)
        conn.execute(
            text("UPDATE lease SET expires_at = :exp, updated_at = :now WHERE id = :id"),
            {"id": lease_id, "exp": new_exp, "now": now},
        )
        conn.execute(
            text(
                "UPDATE agent_execution SET last_heartbeat_at = :now, updated_at = :now "
                "WHERE id = :exec_id"
            ),
            {"exec_id": ctx.execution_id, "now": now},
        )
        _audit.record(
            conn,
            tenant_id=ctx.tenant_id,
            actor_type="agent",
            actor_id=str(ctx.execution_id),
            action="lease.renewed",
            target_type="change",
            target_id=str(ctx.change_id),
            outcome="success",
            trace_id=get_trace_id(),
            request_id=get_request_id(),
            payload={"lease_id": str(lease_id), "fencing_token": fencing_token},
        )
        return {
            "lease_id": str(lease_id),
            "fencing_token": fencing_token,
            "expires_at": new_exp.isoformat(),
        }


def release_lease(
    engine: Engine,
    *,
    ctx: AgentAuthContext,
    lease_id: UUID,
    fencing_token: int,
) -> dict[str, Any]:
    now = datetime.now(UTC)
    with tenant_transaction(engine, ctx.tenant_id) as conn:
        row = (
            conn.execute(
                text(
                    "SELECT id, owner_execution_id, status, fencing_token "
                    "FROM lease WHERE id = :id FOR UPDATE"
                ),
                {"id": lease_id},
            )
            .mappings()
            .first()
        )
        if row is None:
            raise ApiError(ErrorCode.NOT_FOUND, "Lease not found")
        if UUID(str(row["owner_execution_id"])) != ctx.execution_id:
            raise ApiError(ErrorCode.PERMISSION_DENIED, "Lease belongs to another execution")
        if int(row["fencing_token"]) != fencing_token:
            raise ApiError(ErrorCode.STALE_FENCING_TOKEN, "Fencing token mismatch")
        if row["status"] == "revoked_frozen":
            raise ApiError(
                ErrorCode.PERMISSION_DENIED,
                "Frozen lease can only be released by TTL expiry or human override",
            )
        conn.execute(
            text(
                "UPDATE lease SET status = 'released', released_at = :now, "
                "release_reason = 'owner_released', updated_at = :now WHERE id = :id"
            ),
            {"id": lease_id, "now": now},
        )
        _audit.record(
            conn,
            tenant_id=ctx.tenant_id,
            actor_type="agent",
            actor_id=str(ctx.execution_id),
            action="lease.released",
            target_type="change",
            target_id=str(ctx.change_id),
            outcome="success",
            trace_id=get_trace_id(),
            request_id=get_request_id(),
            payload={"lease_id": str(lease_id), "fencing_token": fencing_token},
        )
        return {"lease_id": str(lease_id), "status": "released"}


def validate_resource_write(
    engine: Engine,
    *,
    ctx: AgentAuthContext,
    settings: Settings,
    lease_id: UUID,
    fencing_token: int,
    repo: str,
    paths: list[str],
) -> dict[str, Any]:
    """Enforced write-gate check: lease owner, lazy expiry, fencing token, coverage, contract."""
    if not paths:
        raise ApiError(ErrorCode.VALIDATION_ERROR, "At least one path is required")

    try:
        norm_rel = [normalize_relative_path(p) for p in paths]
        norm_canon = [normalize_resource_path(repo, p) for p in paths]
        norm_repo = norm_canon[0].split(":", 1)[0]
    except InvalidResourcePathError as exc:
        _record_denial_and_check_anomaly(
            engine,
            ctx,
            settings,
            tool="validate_resource_write",
            target=",".join(paths)[:200],
            code="invalid_scope",
            rule_id="path.invalid",
            reason=str(exc),
        )
        raise ApiError(ErrorCode.INVALID_SCOPE, str(exc)) from exc

    now = datetime.now(UTC)
    target_str = ",".join(norm_canon)[:200]

    with tenant_transaction(engine, ctx.tenant_id) as conn:
        lease_row = (
            conn.execute(
                text(
                    "SELECT id, repo, resource_path, owner_execution_id, status, "
                    "fencing_token, expires_at FROM lease WHERE id = :id"
                ),
                {"id": lease_id},
            )
            .mappings()
            .first()
        )

        if lease_row is None:
            err_code, rule_id, msg = (
                ErrorCode.STALE_FENCING_TOKEN,
                "lease.not_found",
                "Lease not found",
            )
        elif UUID(str(lease_row["owner_execution_id"])) != ctx.execution_id:
            err_code, rule_id, msg = (
                ErrorCode.PERMISSION_DENIED,
                "lease.wrong_owner",
                "Lease belongs to another execution",
            )
        elif lease_row["status"] != "active" or lease_row["expires_at"] <= now:
            latest_tok = conn.execute(
                text(
                    "SELECT current_token FROM fencing_counter WHERE tenant_id = :t AND repo = :r"
                ),
                {"t": ctx.tenant_id, "r": lease_row["repo"]},
            ).scalar_one_or_none()
            tok_num = int(latest_tok) if latest_tok is not None else int(lease_row["fencing_token"])
            err_code, rule_id, msg = (
                ErrorCode.STALE_FENCING_TOKEN,
                "lease.expired_or_inactive",
                f"lease expired or superseded by fencing token {tok_num}",
            )
        elif int(lease_row["fencing_token"]) != fencing_token:
            err_code, rule_id, msg = (
                ErrorCode.STALE_FENCING_TOKEN,
                "lease.stale_fencing_token",
                f"lease expired or superseded by fencing token {int(lease_row['fencing_token'])}",
            )
        else:
            # Check if a newer active lease exists on an overlapping path with higher fencing_token.
            uncovered = [
                c for c in norm_canon if not _lease_covers_path(lease_row["resource_path"], c)
            ]
            if uncovered:
                err_code, rule_id, msg = (
                    ErrorCode.INVALID_SCOPE,
                    "lease.path_not_covered",
                    f"Paths outside lease '{lease_row['resource_path']}': {uncovered}",
                )
            else:
                err_code, rule_id, msg = None, "", ""

        if err_code is not None:
            pass
        else:
            is_approved = _has_approved_paths(
                conn, execution_id=ctx.execution_id, repo=norm_repo, rel_paths=norm_rel
            )
            decision = evaluate_task_contract(
                ctx.contract,
                PolicyAction(
                    repo=norm_repo,
                    tool="validate_resource_write",
                    paths=norm_rel,
                    tool_calls_used=ctx.tool_calls_used,
                    files_touched_count=len(norm_rel),
                    approved=is_approved,
                ),
                now=now,
            )
            if not decision.allow:
                err_code = _error_code_from_policy(decision.code)
                rule_id = decision.rule_id
                msg = decision.reason
            else:
                conn.execute(
                    text(
                        "UPDATE agent_execution SET tool_calls_used = tool_calls_used + 1, "
                        "last_heartbeat_at = :now, updated_at = :now WHERE id = :id"
                    ),
                    {"id": ctx.execution_id, "now": now},
                )
                record_policy_decision(
                    conn,
                    tenant_id=ctx.tenant_id,
                    execution_id=ctx.execution_id,
                    change_id=ctx.change_id,
                    tool="validate_resource_write",
                    target=target_str,
                    allow=True,
                    code="ok",
                    rule_id=decision.rule_id,
                    reason=decision.reason,
                )
                _audit.record(
                    conn,
                    tenant_id=ctx.tenant_id,
                    actor_type="agent",
                    actor_id=str(ctx.execution_id),
                    action="gate.write.allowed",
                    target_type="change",
                    target_id=str(ctx.change_id),
                    outcome="success",
                    trace_id=get_trace_id(),
                    request_id=get_request_id(),
                    payload={
                        "lease_id": str(lease_id),
                        "fencing_token": fencing_token,
                        "paths": norm_canon,
                    },
                )
                return {
                    "allow": True,
                    "code": "ok",
                    "lease_id": str(lease_id),
                    "fencing_token": fencing_token,
                    "paths": norm_canon,
                }

    _record_denial_and_check_anomaly(
        engine,
        ctx,
        settings,
        tool="validate_resource_write",
        target=target_str,
        code=err_code.value,
        rule_id=rule_id,
        reason=msg,
    )
    raise ApiError(err_code, msg)


def request_human_approval(
    engine: Engine,
    *,
    ctx: AgentAuthContext,
    repo: str,
    resource_path: str,
    reason: str,
) -> dict[str, Any]:
    try:
        canon = normalize_resource_path(repo, resource_path)
        norm_repo = canon.split(":", 1)[0]
    except InvalidResourcePathError as exc:
        raise ApiError(ErrorCode.INVALID_SCOPE, str(exc)) from exc

    with tenant_transaction(engine, ctx.tenant_id) as conn:
        aid = conn.execute(
            text(
                """
                INSERT INTO approval_request (
                    tenant_id, execution_id, change_id, repo, resource_path, reason, status
                ) VALUES (
                    :t, :exec_id, :chg_id, :repo, :res, :reason, 'pending'
                )
                RETURNING id
                """
            ),
            {
                "t": ctx.tenant_id,
                "exec_id": ctx.execution_id,
                "chg_id": ctx.change_id,
                "repo": norm_repo,
                "res": canon,
                "reason": reason[:500],
            },
        ).scalar_one()
        _audit.record(
            conn,
            tenant_id=ctx.tenant_id,
            actor_type="agent",
            actor_id=str(ctx.execution_id),
            action="approval.requested",
            target_type="change",
            target_id=str(ctx.change_id),
            outcome="success",
            trace_id=get_trace_id(),
            request_id=get_request_id(),
            payload={"approval_id": str(aid), "resource_path": canon, "reason": reason[:200]},
        )
        return {"approval_id": str(aid), "status": "pending", "resource_path": canon}


def get_change_coordination(conn: Connection, change_id: UUID) -> dict[str, Any]:
    now = datetime.now(UTC)
    leases = (
        conn.execute(
            text(
                """
                SELECT l.id, l.repo, l.resource_path, l.mode, l.owner_execution_id,
                       l.status, l.fencing_token, l.expires_at, l.acquired_at,
                       l.released_at, l.release_reason, a.name AS agent_name
                FROM lease l
                JOIN agent_execution e ON e.id = l.owner_execution_id AND e.tenant_id = l.tenant_id
                JOIN agent a ON a.id = e.agent_id AND a.tenant_id = l.tenant_id
                WHERE l.change_id = :chg_id
                ORDER BY l.acquired_at DESC
                LIMIT 50
                """
            ),
            {"chg_id": change_id},
        )
        .mappings()
        .all()
    )
    active_leases = [
        {
            "id": str(r["id"]),
            "repo": r["repo"],
            "resource_path": r["resource_path"],
            "owner_execution_id": str(r["owner_execution_id"]),
            "agent_name": r["agent_name"],
            "status": "expired"
            if r["status"] in ("active", "revoked_frozen") and r["expires_at"] <= now
            else r["status"],
            "fencing_token": int(r["fencing_token"]),
            "expires_at": r["expires_at"].isoformat(),
            "acquired_at": r["acquired_at"].isoformat(),
        }
        for r in leases
    ]

    execs = (
        conn.execute(
            text(
                """
                SELECT e.id, e.agent_id, a.name AS agent_name, a.owner AS agent_owner,
                       e.contract_id, e.contract_version, e.status, e.tool_calls_used,
                       e.last_heartbeat_at, e.started_at, e.ended_at, e.reason
                FROM agent_execution e
                JOIN agent a ON a.id = e.agent_id AND a.tenant_id = e.tenant_id
                WHERE e.change_id = :chg_id
                ORDER BY e.started_at DESC
                LIMIT 50
                """
            ),
            {"chg_id": change_id},
        )
        .mappings()
        .all()
    )
    executions = [
        {
            "id": str(r["id"]),
            "agent_id": str(r["agent_id"]),
            "agent_name": r["agent_name"],
            "agent_owner": r["agent_owner"],
            "contract_id": str(r["contract_id"]),
            "contract_version": int(r["contract_version"]),
            "status": r["status"],
            "tool_calls_used": int(r["tool_calls_used"]),
            "last_heartbeat_at": r["last_heartbeat_at"].isoformat(),
            "started_at": r["started_at"].isoformat(),
            "ended_at": r["ended_at"].isoformat() if r["ended_at"] else None,
            "reason": r["reason"],
        }
        for r in execs
    ]

    denied = (
        conn.execute(
            text(
                """
                SELECT id, execution_id, tool, target, code, rule_id, reason, trace_id, created_at
                FROM policy_decision
                WHERE change_id = :chg_id AND decision = 'deny'
                ORDER BY created_at DESC
                LIMIT 25
                """
            ),
            {"chg_id": change_id},
        )
        .mappings()
        .all()
    )
    denied_attempts = [
        {
            "id": str(r["id"]),
            "execution_id": str(r["execution_id"]),
            "tool": r["tool"],
            "target": r["target"],
            "code": r["code"],
            "rule_id": r["rule_id"],
            "reason": r["reason"],
            "trace_id": r["trace_id"],
            "created_at": r["created_at"].isoformat(),
        }
        for r in denied
    ]
    conflicts = [
        d for d in denied_attempts if d["code"] in ("lease_conflict", "stale_fencing_token")
    ]

    approvals = (
        conn.execute(
            text(
                """
                SELECT id, execution_id, repo, resource_path, reason, status,
                       decided_by, decision_reason, decided_at, created_at
                FROM approval_request
                WHERE change_id = :chg_id
                ORDER BY created_at DESC
                LIMIT 25
                """
            ),
            {"chg_id": change_id},
        )
        .mappings()
        .all()
    )

    return {
        "change_id": str(change_id),
        "leases": active_leases,
        "executions": executions,
        "denied_attempts": denied_attempts,
        "conflicts": conflicts,
        "approvals": [
            {
                "id": str(a["id"]),
                "execution_id": str(a["execution_id"]),
                "repo": a["repo"],
                "resource_path": a["resource_path"],
                "reason": a["reason"],
                "status": a["status"],
                "decided_by": a["decided_by"],
                "decision_reason": a["decision_reason"],
                "decided_at": a["decided_at"].isoformat() if a["decided_at"] else None,
                "created_at": a["created_at"].isoformat(),
            }
            for a in approvals
        ],
    }
