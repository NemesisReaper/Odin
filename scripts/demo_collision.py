#!/usr/bin/env python3
"""Deterministic collision demo on the KAN-1 Change.

Demonstrates:
  1. Two agent identities (`demo-agent-a`, `demo-agent-b`) sharing a task contract on KAN-1.
  2. Agent A acquires an exclusive lease on `services/auth/**` (fencing_token N) and writes
     `services/auth/token_refresh.py` through `odin-gate` (ALLOWED).
  3. Agent B requests an overlapping lease on `services/auth/token_refresh.py` -> DENIED
     with `lease_conflict` (returning Agent A's lease owner & expiry metadata).
  4. Agent B attempts a write through `odin-gate` with a stale/wrong fencing token -> BLOCKED
     with `permission_denied` / `stale_fencing_token`.
  5. Ends by verifying the tenant's tamper-evident audit hash chain (`verify_chain`).

Idempotent & resettable via `make demo-reset` (removes only the demo agents/leases/executions
using the owner DB URL; never touches KAN-1 Change or real Evidence).
"""

import argparse
import json
import os
import sys
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from odin_evidence.audit import AuditWriter, verify_chain
from sqlalchemy import Engine, create_engine, text

from services.api.agent_auth import authenticate_agent_token, generate_execution_token
from services.api.config import get_settings
from services.api.db import provision_tenant, tenant_transaction
from services.api.errors import ApiError
from services.api.governance import acquire_leases, validate_resource_write

DEMO_AGENTS = ("demo-agent-a", "demo-agent-b")
_audit = AuditWriter()


def _app_engine() -> Engine:
    url = os.environ.get(
        "TEST_DATABASE_URL",
        "postgresql+psycopg://odin_app:change-me-locally@localhost:5432/odin",
    )
    return create_engine(url, pool_pre_ping=True)


def _owner_engine() -> Engine:
    url = os.environ.get(
        "TEST_MIGRATION_DATABASE_URL",
        "postgresql+psycopg://odin:change-me-locally@localhost:5432/odin",
    )
    return create_engine(url, pool_pre_ping=True)


def _find_kan1_tenant_and_change(owner_engine: Engine, app_engine: Engine) -> tuple[UUID, UUID]:
    with owner_engine.connect() as conn:
        row = (
            conn.execute(
                text(
                    "SELECT tenant_id, id FROM change "
                    "WHERE source_external_id = 'KAN-1' "
                    "ORDER BY source_verified DESC, created_at ASC LIMIT 1"
                )
            )
            .mappings()
            .first()
        )
    if row is not None:
        return UUID(str(row["tenant_id"])), UUID(str(row["id"]))

    # Fallback: provision a local demo tenant + KAN-1 Change if none exists yet.
    tenant_id = provision_tenant(
        app_engine,
        cloud_id="demo-cloud-kan1",
        installation_id="ari:cloud:ecosystem::installation/demo-kan1",
        site_url="https://odin-labs.atlassian.net",
        environment="DEVELOPMENT",
    )
    with tenant_transaction(app_engine, tenant_id) as conn:
        chg_id = conn.execute(
            text(
                "INSERT INTO change (tenant_id, source_type, source_external_id, title) "
                "VALUES (:t, 'jira_issue', 'KAN-1', 'Demo KAN-1 Change') "
                "ON CONFLICT (tenant_id, source_type, source_external_id) "
                "DO UPDATE SET updated_at = now() RETURNING id"
            ),
            {"t": tenant_id},
        ).scalar_one()
    return tenant_id, UUID(str(chg_id))


def reset_demo() -> None:
    owner_eng = _owner_engine()
    with owner_eng.begin() as conn:
        # Remove ONLY demo agents and their dependent leases/executions/credentials/decisions.
        exec_ids = [
            row[0]
            for row in conn.execute(
                text(
                    "SELECT e.id FROM agent_execution e "
                    "JOIN agent a ON a.id = e.agent_id WHERE a.name = ANY(:names)"
                ),
                {"names": list(DEMO_AGENTS)},
            ).all()
        ]
        if exec_ids:
            conn.execute(
                text("DELETE FROM approval_request WHERE execution_id = ANY(:eids)"),
                {"eids": exec_ids},
            )
            conn.execute(
                text("DELETE FROM policy_decision WHERE execution_id = ANY(:eids)"),
                {"eids": exec_ids},
            )
            conn.execute(
                text("DELETE FROM lease WHERE owner_execution_id = ANY(:eids)"),
                {"eids": exec_ids},
            )
            conn.execute(
                text("DELETE FROM agent_credential WHERE execution_id = ANY(:eids)"),
                {"eids": exec_ids},
            )
            conn.execute(
                text("DELETE FROM agent_execution WHERE id = ANY(:eids)"),
                {"eids": exec_ids},
            )
        conn.execute(
            text(
                "DELETE FROM agent_capability WHERE agent_id IN "
                "(SELECT id FROM agent WHERE name = ANY(:names))"
            ),
            {"names": list(DEMO_AGENTS)},
        )
        conn.execute(
            text("DELETE FROM agent WHERE name = ANY(:names)"),
            {"names": list(DEMO_AGENTS)},
        )
        conn.execute(
            text("DELETE FROM idempotency_key WHERE key LIKE 'demo-collision:%'"),
        )
    print("demo-reset: removed demo agents, executions, credentials, leases, and policy decisions.")


def run_demo() -> int:
    app_eng = _app_engine()
    owner_eng = _owner_engine()
    settings = get_settings()

    reset_demo()
    tenant_id, change_id = _find_kan1_tenant_and_change(owner_eng, app_eng)
    print("\n=== ContextGuard (odin) Agent Collision Demo ===")
    print(f"Tenant: {tenant_id}")
    print(f"Change: {change_id} (KAN-1)\n")

    now = datetime.now(UTC)
    allowed_tools = [
        "acquire_resource_lease",
        "renew_resource_lease",
        "validate_resource_write",
        "release_resource_lease",
        "get_change_context",
    ]

    with tenant_transaction(app_eng, tenant_id) as conn:
        # 1. Register demo-agent-a and demo-agent-b + shared contract on KAN-1.
        agent_ids: dict[str, UUID] = {}
        for name in DEMO_AGENTS:
            aid = conn.execute(
                text(
                    "INSERT INTO agent (tenant_id, name, owner, provider, model, environment, "
                    "status, trust_state) VALUES (:t, :n, 'demo-owner', 'demo', 'demo-v1', "
                    "'development', 'active', 'unrated') RETURNING id"
                ),
                {"t": tenant_id, "n": name},
            ).scalar_one()
            agent_ids[name] = UUID(str(aid))

        contract_key = uuid4()
        contract_id = conn.execute(
            text(
                """
                INSERT INTO task_contract (
                    tenant_id, contract_key, version, change_id, repo,
                    allowed_paths, prohibited_paths, allowed_tools,
                    max_tool_calls, max_files_touched, expires_at, created_by
                ) VALUES (
                    :t, :ck, 1, :chg, 'odin',
                    '["services/auth/**"]'::jsonb, '["services/auth/secrets/**"]'::jsonb,
                    CAST(:tools AS jsonb), 50, 10, :exp, 'demo-human'
                ) RETURNING id
                """
            ),
            {
                "t": tenant_id,
                "ck": contract_key,
                "chg": change_id,
                "tools": json.dumps(allowed_tools),
                "exp": now + timedelta(hours=1),
            },
        ).scalar_one()

        tokens: dict[str, str] = {}
        exec_ids: dict[str, UUID] = {}
        for name in DEMO_AGENTS:
            eid = conn.execute(
                text(
                    "INSERT INTO agent_execution (tenant_id, agent_id, change_id, contract_id, "
                    "contract_version, status) VALUES (:t, :aid, :chg, :cid, 1, 'running') "
                    "RETURNING id"
                ),
                {"t": tenant_id, "aid": agent_ids[name], "chg": change_id, "cid": contract_id},
            ).scalar_one()
            raw, th = generate_execution_token()
            conn.execute(
                text(
                    "INSERT INTO agent_credential (tenant_id, execution_id, token_hash, repo, "
                    "change_id, allowed_tools, expires_at) "
                    "VALUES (:t, :eid, :th, 'odin', :chg, CAST(:tools AS jsonb), :exp)"
                ),
                {
                    "t": tenant_id,
                    "eid": eid,
                    "th": th,
                    "chg": change_id,
                    "tools": json.dumps(allowed_tools),
                    "exp": now + timedelta(minutes=30),
                },
            )
            tokens[name] = raw
            exec_ids[name] = UUID(str(eid))

    ctx_a = authenticate_agent_token(app_eng, tokens["demo-agent-a"])
    ctx_b = authenticate_agent_token(app_eng, tokens["demo-agent-b"])
    print(f"[1] Registered demo-agent-a (exec {ctx_a.execution_id})")
    print(f"    Registered demo-agent-b (exec {ctx_b.execution_id}) under contract {contract_id}")

    # 2. Agent A acquires exclusive lease on services/auth/** and writes via gate.
    lease_a = acquire_leases(
        app_eng,
        ctx=ctx_a,
        settings=settings,
        repo="odin",
        resources=["services/auth/**"],
        ttl_seconds=300,
        idempotency_key=f"demo-collision:a:{uuid4().hex}",
    )
    print(
        f"[2] Agent A ACQUIRED exclusive lease {lease_a['lease_id']} on 'odin:services/auth/**' "
        f"(fencing_token={lease_a['fencing_token']})"
    )

    gate_a = validate_resource_write(
        app_eng,
        ctx=ctx_a,
        settings=settings,
        lease_id=UUID(lease_a["lease_id"]),
        fencing_token=lease_a["fencing_token"],
        repo="odin",
        paths=["services/auth/token_refresh.py"],
    )
    print(
        f"[3] Agent A WRITE via gate on 'services/auth/token_refresh.py' -> "
        f"ALLOW={gate_a['allow']} (fencing_token={gate_a['fencing_token']})"
    )

    # 3. Agent B requests overlapping lease -> DENIED with lease_conflict.
    try:
        acquire_leases(
            app_eng,
            ctx=ctx_b,
            settings=settings,
            repo="odin",
            resources=["services/auth/token_refresh.py"],
            ttl_seconds=300,
            idempotency_key=f"demo-collision:b:{uuid4().hex}",
        )
        print("[4] UNEXPECTED: Agent B acquired overlapping lease!", file=sys.stderr)
        return 1
    except ApiError as exc:
        print(
            f"[4] Agent B overlapping acquire -> DENIED [{exc.code.value}]: {exc.message} "
            f"(conflict owner={exc.details.get('owner_execution_id') if exc.details else '?'})"
        )

    # 4. Agent B attempts a write with a stale/wrong fencing token -> BLOCKED!
    try:
        validate_resource_write(
            app_eng,
            ctx=ctx_b,
            settings=settings,
            lease_id=UUID(lease_a["lease_id"]),
            fencing_token=max(1, lease_a["fencing_token"] - 1),
            repo="odin",
            paths=["services/auth/token_refresh.py"],
        )
        print("[5] UNEXPECTED: Agent B write succeeded!", file=sys.stderr)
        return 1
    except ApiError as exc:
        print(
            f"[5] Agent B unauthorized write via gate -> BLOCKED [{exc.code.value}]: {exc.message}"
        )

    # 5. Stale-token beat: expire Agent A's lease, Agent B acquires (higher fencing token),
    #    then Agent A attempts a write with its OLD fencing token -> BLOCKED [stale_fencing_token].
    with tenant_transaction(app_eng, tenant_id) as conn:
        conn.execute(
            text("UPDATE lease SET expires_at = :past WHERE id = :id"),
            {"past": datetime.now(UTC) - timedelta(seconds=10), "id": UUID(lease_a["lease_id"])},
        )
    lease_b = acquire_leases(
        app_eng,
        ctx=ctx_b,
        settings=settings,
        repo="odin",
        resources=["services/auth/**"],
        ttl_seconds=300,
        idempotency_key=f"demo-collision:b-regrant:{uuid4().hex}",
    )
    print(
        f"[6] Agent A lease expired; Agent B ACQUIRED 'odin:services/auth/**' "
        f"(fencing_token={lease_b['fencing_token']} > old {lease_a['fencing_token']})"
    )
    try:
        validate_resource_write(
            app_eng,
            ctx=ctx_a,
            settings=settings,
            lease_id=UUID(lease_a["lease_id"]),
            fencing_token=lease_a["fencing_token"],
            repo="odin",
            paths=["services/auth/token_refresh.py"],
        )
        print("[7] UNEXPECTED: Agent A stale-token write succeeded!", file=sys.stderr)
        return 1
    except ApiError as exc:
        print(
            f"[7] Agent A write with OLD fencing_token={lease_a['fencing_token']} -> "
            f"BLOCKED [{exc.code.value}]: {exc.message}"
        )

    # 6. Verify tenant audit chain.
    with tenant_transaction(app_eng, tenant_id) as conn:
        verify = verify_chain(conn, tenant_id)
    print(
        f"[8] Audit chain verify -> ok={verify.ok}, checked_events={verify.checked_events}, "
        f"broken_seq={verify.broken_seq}\n"
    )
    return 0 if verify.ok else 1


def main() -> int:
    parser = argparse.ArgumentParser(description="ContextGuard collision demo")
    parser.add_argument("--reset", action="store_true", help="Remove demo agents/leases only")
    args = parser.parse_args()
    if args.reset:
        reset_demo()
        return 0
    return run_demo()


if __name__ == "__main__":
    raise SystemExit(main())
