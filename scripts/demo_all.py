#!/usr/bin/env python3
"""Unified rehearsal command (`make demo-all` / `make demo-all-reset`).

Runs collision, drift, graph, and trace demos in sequence against the explicitly selected
target tenant (`--cloud-id` / `ODIN_TARGET_CLOUD_ID`), prints a single video-beat timeline,
and ends with `verify_chain`.
"""

import argparse
import os
import subprocess
import sys
from uuid import UUID

from odin_evidence.audit import verify_chain
from sqlalchemy import create_engine, text

from services.api.db import tenant_transaction

DEFAULT_CLOUD_ID = "28367dde-5b10-4ac7-9898-7177f80e8ef3"
DEFAULT_ENV = "DEVELOPMENT"


def _run_step(label: str, cmd: list[str], env: dict[str, str]) -> None:
    print(f"\n==================== {label} ====================")
    res = subprocess.run(cmd, env=env, check=False)  # noqa: S603
    if res.returncode != 0:
        raise SystemExit(f"Step failed ({label}) with exit code {res.returncode}")


def _verify_target_tenant(cloud_id: str, environment: str) -> UUID:
    owner_url = os.environ.get(
        "OWNER_DATABASE_URL",
        "postgresql+psycopg://odin:change-me-locally@127.0.0.1:5432/odin",
    )
    eng = create_engine(owner_url, pool_pre_ping=True)
    with eng.connect() as conn:
        row = (
            conn.execute(
                text("SELECT id FROM tenant WHERE cloud_id = :c AND environment = :e LIMIT 1"),
                {"c": cloud_id, "e": environment},
            )
            .mappings()
            .first()
        )
    if row is None:
        raise SystemExit(
            f"REFUSED: No tenant found for cloud_id={cloud_id} environment={environment}. "
            "Pass --cloud-id or set ODIN_TARGET_CLOUD_ID."
        )
    return UUID(str(row["id"]))


def main() -> int:
    parser = argparse.ArgumentParser(description="Run all ContextGuard demos in sequence")
    parser.add_argument(
        "--cloud-id",
        default=os.environ.get("ODIN_TARGET_CLOUD_ID", DEFAULT_CLOUD_ID),
    )
    parser.add_argument(
        "--environment",
        default=os.environ.get("ODIN_TARGET_ENV", DEFAULT_ENV),
    )
    parser.add_argument("--reset", action="store_true", help="Reset all demo data")
    args = parser.parse_args()

    tenant_id = _verify_target_tenant(args.cloud_id, args.environment)
    env = dict(os.environ)
    env["PYTHONPATH"] = "."
    env["ODIN_TARGET_CLOUD_ID"] = args.cloud_id
    env["ODIN_TARGET_ENV"] = args.environment

    py = sys.executable
    flag = ["--reset"] if args.reset else []

    steps = [
        ("BEAT 1: Agent Collision & Fencing Tokens", [py, "scripts/demo_collision.py", *flag]),
        ("BEAT 2: Decision Drift & Release Readiness", [py, "scripts/demo_drift.py", *flag]),
        (
            "BEAT 3: Dependency Graph & Architecture Violations",
            [py, "scripts/demo_graph.py", *flag],
        ),
        ("BEAT 4: Requirements, Ambiguity & Traceability", [py, "scripts/demo_trace.py", *flag]),
    ]
    if args.reset:
        steps = list(reversed(steps))

    for label, cmd in steps:
        _run_step(label, cmd, env)

    # Final audit chain verification on the target tenant.
    app_url = os.environ.get(
        "DATABASE_URL",
        "postgresql+psycopg://odin_app:change-me-locally@127.0.0.1:5432/odin",
    )
    app_eng = create_engine(app_url, pool_pre_ping=True)
    with tenant_transaction(app_eng, tenant_id) as conn:
        chain = verify_chain(conn, tenant_id)

    print("\n==================== FINAL AUDIT CHAIN CHECK ====================")
    print(f"Tenant: {tenant_id} | cloud_id={args.cloud_id} | env={args.environment}")
    print(f"verify_chain: ok={chain.ok} checked_events={chain.checked_events}")
    if not chain.ok:
        raise SystemExit(f"Audit chain verification FAILED at seq={chain.broken_seq}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
