"""Integration tests for odin-gate: temp git repo pre-commit hook + apply-patch."""

import os
import subprocess
import sys
import threading
from pathlib import Path
from uuid import uuid4

import uvicorn
from fastapi.testclient import TestClient
from sqlalchemy import Engine

from services.api.auth import JwksCache, get_db_engine, get_jwks_cache
from services.api.config import Settings, get_settings
from services.api.main import app
from tests.conftest import (
    APP_ID,
    JWKS_URL,
    TEST_DATABASE_URL,
    make_fit_token,
    make_jwks_transport,
    unique_tenant_claims,
)
from tests.integration.test_agent_governance import _bootstrap_execution

GATE_SCRIPT = Path(__file__).resolve().parents[2] / "tools" / "odin-gate" / "odin_gate.py"


def _run(
    cmd: list[str], cwd: Path, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess:
    return subprocess.run(  # noqa: S603
        cmd, cwd=str(cwd), env=env, capture_output=True, text=True, check=False
    )


def test_odin_gate_precommit_hook_blocks_prohibited_and_protected_and_allows_valid(
    tmp_path: Path, app_engine: Engine
) -> None:
    """Group 7: End-to-end in a temporary git repo with installed pre-commit hook + apply-patch."""
    settings = Settings(
        database_url=TEST_DATABASE_URL,
        forge_app_id=APP_ID,
        forge_jwks_url=JWKS_URL,
        jwt_leeway_seconds=0,
        anomaly_max_denials=20,
        _env_file=None,
    )
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_jwks_cache] = lambda: JwksCache(transport=make_jwks_transport())
    app.dependency_overrides[get_db_engine] = lambda: app_engine

    # Spin up uvicorn on a free ephemeral localhost port for the real subprocess hook to call.
    import socket

    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        pass

    try:
        client = TestClient(app)
        c, i = unique_tenant_claims("gate-e2e")
        fit = make_fit_token(cloud_id=c, installation_id=i)
        ex = _bootstrap_execution(
            client,
            fit=fit,
            agent_name="gate-agent",
            allowed_paths=["services/auth/**", "infra/migrations/**"],
            prohibited_paths=["services/auth/secrets/**"],
        )
        lease = client.post(
            "/v1/agent/leases/acquire",
            headers={
                "Authorization": f"Bearer {ex['token']}",
                "Idempotency-Key": f"gl-{uuid4().hex}",
            },
            json={"repo": "odin", "resources": ["services/auth/**"], "ttl_seconds": 300},
        ).json()

        # Init temp git repo and install the real pre-commit hook.
        repo_dir = tmp_path / "repo"
        repo_dir.mkdir()
        assert _run(["git", "init", "-q"], repo_dir).returncode == 0
        assert _run(["git", "config", "user.name", "tester"], repo_dir).returncode == 0
        assert _run(["git", "config", "user.email", "tester@localhost"], repo_dir).returncode == 0

        inst = _run(
            [sys.executable, str(GATE_SCRIPT), "install-hook", "--repo-dir", str(repo_dir)],
            repo_dir,
        )
        assert inst.returncode == 0, inst.stderr

        env = {
            **os.environ,
            "ODIN_API_URL": f"http://127.0.0.1:{port}",
            "ODIN_REPO": "odin",
            "ODIN_EXECUTION_TOKEN": ex["token"],
            "ODIN_LEASE_ID": lease["lease_id"],
            "ODIN_FENCING_TOKEN": str(lease["fencing_token"]),
        }

        # 1. Valid path inside lease -> git commit SUCCEEDS.
        ok_file = repo_dir / "services" / "auth" / "handler.py"
        ok_file.parent.mkdir(parents=True)
        ok_file.write_text("print('ok')\n", encoding="utf-8")
        assert _run(["git", "add", "services/auth/handler.py"], repo_dir).returncode == 0
        commit_ok = _run(["git", "commit", "-m", "valid"], repo_dir, env=env)
        assert commit_ok.returncode == 0, commit_ok.stderr

        # 2. Prohibited path -> pre-commit hook BLOCKS commit with invalid_scope.
        bad_file = repo_dir / "services" / "auth" / "secrets" / "k.py"
        bad_file.parent.mkdir(parents=True)
        bad_file.write_text("x = 1\n", encoding="utf-8")
        assert _run(["git", "add", "services/auth/secrets/k.py"], repo_dir).returncode == 0
        commit_prohibited = _run(["git", "commit", "-m", "prohibited"], repo_dir, env=env)
        assert commit_prohibited.returncode != 0
        assert "invalid_scope" in commit_prohibited.stderr
        assert (
            _run(["git", "reset", "-q", "HEAD", "services/auth/secrets/k.py"], repo_dir).returncode
            == 0
        )

        # 3. Protected path (infra/migrations/**) without approval -> apply-patch REFUSES to write!
        mig_lease = client.post(
            "/v1/agent/leases/acquire",
            headers={
                "Authorization": f"Bearer {ex['token']}",
                "Idempotency-Key": f"ml-{uuid4().hex}",
            },
            json={"repo": "odin", "resources": ["services/auth/ok.py"]},
        )
        assert mig_lease.status_code == 409  # already leased by self

        # Try apply-patch on protected path (.env under services/auth/.env) -> blocked!
        env_file = repo_dir / "services" / "auth" / ".env"
        patch_deny = _run(
            [
                sys.executable,
                str(GATE_SCRIPT),
                "apply-patch",
                "--repo-dir",
                str(repo_dir),
                "--path",
                "services/auth/.env",
                "--content",
                "SECRET=1\n",
            ],
            repo_dir,
            env=env,
        )
        assert patch_deny.returncode != 0
        assert "approval_required" in patch_deny.stderr
        assert not env_file.exists()

        # 4. Controlled apply-patch on valid path -> writes file cleanly.
        patch_ok = _run(
            [
                sys.executable,
                str(GATE_SCRIPT),
                "apply-patch",
                "--repo-dir",
                str(repo_dir),
                "--path",
                "services/auth/patched.py",
                "--content",
                "ok = True\n",
            ],
            repo_dir,
            env=env,
        )
        assert patch_ok.returncode == 0, patch_ok.stderr
        assert (repo_dir / "services" / "auth" / "patched.py").read_text(
            encoding="utf-8"
        ) == "ok = True\n"
    finally:
        server.should_exit = True
        thread.join(timeout=5)
        app.dependency_overrides.clear()
