"""Integration test for scripts/demo_collision.py: verifies both denial codes & idempotent reset."""

import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]
DEMO_SCRIPT = REPO_ROOT / "scripts" / "demo_collision.py"


def _run_demo(*extra_args: str) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "PYTHONPATH": str(REPO_ROOT)}
    return subprocess.run(  # noqa: S603
        [sys.executable, str(DEMO_SCRIPT), *extra_args],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def test_demo_collision_shows_both_denial_codes_and_reset_is_idempotent() -> None:
    res = _run_demo()
    assert res.returncode == 0, res.stderr
    assert "lease_conflict" in res.stdout
    assert "stale_fencing_token" in res.stdout
    assert "Audit chain verify -> ok=True" in res.stdout

    # Idempotent reset (running twice must succeed cleanly).
    r1 = _run_demo("--reset")
    r2 = _run_demo("--reset")
    assert r1.returncode == 0, r1.stderr
    assert r2.returncode == 0, r2.stderr
