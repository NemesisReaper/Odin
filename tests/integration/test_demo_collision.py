"""Integration test for scripts/demo_collision.py: verifies both denial codes & idempotent reset."""

import os
import subprocess
import sys
from pathlib import Path

from sqlalchemy import Engine, text

from services.api.db import provision_tenant, tenant_transaction
from tests.conftest import TEST_DATABASE_URL, TEST_MIGRATION_DATABASE_URL, unique_tenant_claims

REPO_ROOT = Path(__file__).resolve().parents[2]
DEMO_SCRIPT = REPO_ROOT / "scripts" / "demo_collision.py"


def _run_demo(*extra_args: str) -> subprocess.CompletedProcess[str]:
    env = {
        **os.environ,
        "PYTHONPATH": str(REPO_ROOT),
        "TEST_DATABASE_URL": TEST_DATABASE_URL,
        "TEST_MIGRATION_DATABASE_URL": TEST_MIGRATION_DATABASE_URL,
    }
    return subprocess.run(  # noqa: S603
        [sys.executable, str(DEMO_SCRIPT), *extra_args],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_demo_collision_shows_both_denial_codes_and_reset_is_idempotent(
    app_engine: Engine,
) -> None:
    cloud_id, inst_id = unique_tenant_claims("demo-col")
    tenant_id = provision_tenant(
        app_engine,
        cloud_id=cloud_id,
        installation_id=inst_id,
        site_url="https://demo-test.atlassian.net",
        environment="DEVELOPMENT",
        product="jira",
    )
    with tenant_transaction(app_engine, tenant_id) as conn:
        conn.execute(
            text(
                "INSERT INTO change (tenant_id, source_type, source_external_id, title) "
                "VALUES (:t, 'jira_issue', 'KAN-1', 'Demo Test KAN-1')"
            ),
            {"t": tenant_id},
        )

    res = _run_demo("--cloud-id", cloud_id)
    assert res.returncode == 0, res.stderr
    assert "lease_conflict" in res.stdout
    assert "stale_fencing_token" in res.stdout
    assert "Audit chain verify -> ok=True" in res.stdout

    # Idempotent reset (running twice must succeed cleanly).
    r1 = _run_demo("--cloud-id", cloud_id, "--reset")
    r2 = _run_demo("--cloud-id", cloud_id, "--reset")
    assert r1.returncode == 0, r1.stderr
    assert r2.returncode == 0, r2.stderr

    # Missing cloud_id fails loudly instead of falling back to another tenant.
    missing = _run_demo("--cloud-id", "nonexistent-cloud-id-xyz")
    assert missing.returncode != 0
    assert "No tenant found" in missing.stderr
