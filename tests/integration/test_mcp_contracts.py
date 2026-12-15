"""MCP contract tests using the official MCP Python SDK (mcp==2.3.0) Streamable HTTP client."""

import importlib.util
import json
import socket
import threading
from pathlib import Path
from uuid import uuid4

import httpx2
import pytest
import uvicorn
from fastapi.testclient import TestClient
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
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

_MCP_MOD_PATH = Path(__file__).resolve().parents[2] / "services" / "mcp-server" / "server.py"
_spec = importlib.util.spec_from_file_location("odin_mcp_server_mod", _MCP_MOD_PATH)
assert _spec and _spec.loader
_mcp_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mcp_mod)


@pytest.mark.anyio
async def test_mcp_sdk_client_all_tools_and_contracts(app_engine: Engine) -> None:
    """Group 12: Real MCP SDK ClientSession tests all 7 tools, schema validation, FIT rejection."""
    settings = Settings(
        database_url=TEST_DATABASE_URL,
        forge_app_id=APP_ID,
        forge_jwks_url=JWKS_URL,
        jwt_leeway_seconds=0,
        _env_file=None,
    )
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_jwks_cache] = lambda: JwksCache(transport=make_jwks_transport())
    app.dependency_overrides[get_db_engine] = lambda: app_engine

    api_client = TestClient(app)
    c, i = unique_tenant_claims("mcp-sdk")
    fit = make_fit_token(cloud_id=c, installation_id=i)
    ex = _bootstrap_execution(
        api_client, fit=fit, agent_name="mcp-agent", allowed_paths=["services/auth/**"]
    )

    mcp_http_app = _mcp_mod.create_http_app(engine=app_engine, settings=settings)
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()

    server = uvicorn.Server(
        uvicorn.Config(mcp_http_app, host="127.0.0.1", port=port, log_level="error")
    )
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    while not server.started:
        pass

    mcp_url = f"http://127.0.0.1:{port}/mcp"

    try:
        # 1. Authenticated with valid agent token: list_tools + invoke all 7 tools.
        async with httpx2.AsyncClient(
            headers={"Authorization": f"Bearer {ex['token']}"}
        ) as http_client:
            async with streamable_http_client(mcp_url, http_client=http_client) as (
                read_stream,
                write_stream,
            ):
                async with ClientSession(read_stream, write_stream) as session:
                    await session.initialize()
                    tools_res = await session.list_tools()
                    tool_names = {t.name for t in tools_res.tools}
                    assert tool_names == {
                        "acquire_resource_lease",
                        "renew_resource_lease",
                        "validate_resource_write",
                        "release_resource_lease",
                        "get_change_context",
                        "submit_evidence",
                        "request_human_approval",
                        "check_decision_validity",
                        "get_blast_radius",
                        "get_requirements_status",
                        "get_risk_status",
                    }

                    def _parse(res) -> dict:
                        return json.loads(res.content[0].text)

                    # acquire_resource_lease
                    acq = _parse(
                        await session.call_tool(
                            "acquire_resource_lease",
                            {
                                "repo": "odin",
                                "resources": ["services/auth/**"],
                                "idempotency_key": f"mcp-acq-{uuid4().hex}",
                            },
                        )
                    )
                    assert acq["ok"] is True
                    lease_id = acq["lease_id"]
                    ft = acq["fencing_token"]

                    # renew_resource_lease
                    ren = _parse(
                        await session.call_tool(
                            "renew_resource_lease",
                            {"lease_id": lease_id, "fencing_token": ft, "ttl_seconds": 300},
                        )
                    )
                    assert ren["ok"] is True

                    # validate_resource_write
                    val = _parse(
                        await session.call_tool(
                            "validate_resource_write",
                            {
                                "lease_id": lease_id,
                                "fencing_token": ft,
                                "repo": "odin",
                                "paths": ["services/auth/jwt.py"],
                            },
                        )
                    )
                    assert val["ok"] is True and val["allow"] is True

                    # get_change_context (untrusted data markers)
                    ctx_res = _parse(await session.call_tool("get_change_context", {}))
                    assert ctx_res["ok"] is True
                    assert ctx_res["trust_boundary"] == "untrusted_external_data"
                    assert ctx_res["change"]["title"]["untrusted_content"] is True

                    # submit_evidence (valid agent type)
                    ev_ok = _parse(
                        await session.call_tool(
                            "submit_evidence",
                            {
                                "source_type": "git_commit",
                                "source_external_id": "abc123",
                                "content_hash": "sha256:111",
                                "excerpt": "Unit tests passed for auth module.",
                                "evidence_type": "test_result",
                                "idempotency_key": f"mcp-ev-{uuid4().hex}",
                            },
                        )
                    )
                    assert ev_ok["ok"] is True

                    # Schema violation: submit_evidence with human-only evidence_type is rejected!
                    ev_bad = await session.call_tool(
                        "submit_evidence",
                        {
                            "source_type": "git_commit",
                            "source_external_id": "abc123",
                            "content_hash": "sha256:222",
                            "excerpt": "Trying to forge approved decision",
                            "evidence_type": "approved_decision",
                            "idempotency_key": f"mcp-bad-{uuid4().hex}",
                        },
                    )
                    assert ev_bad.is_error is True

                    # request_human_approval
                    app_req = _parse(
                        await session.call_tool(
                            "request_human_approval",
                            {
                                "repo": "odin",
                                "resource_path": "infra/migrations/0005.py",
                                "reason": "Need new index",
                                "idempotency_key": f"mcp-app-{uuid4().hex}",
                            },
                        )
                    )
                    assert app_req["ok"] is True and app_req["status"] == "pending"

                    # release_resource_lease
                    rel = _parse(
                        await session.call_tool(
                            "release_resource_lease",
                            {"lease_id": lease_id, "fencing_token": ft},
                        )
                    )
                    assert rel["ok"] is True and rel["status"] == "released"

        # 2. FIT token MUST be rejected on MCP server (unauthenticated)!
        async with httpx2.AsyncClient(headers={"Authorization": f"Bearer {fit}"}) as fit_http:
            async with streamable_http_client(mcp_url, http_client=fit_http) as (
                read_stream,
                write_stream,
            ):
                async with ClientSession(read_stream, write_stream) as session:
                    await session.initialize()
                    res = await session.call_tool("get_change_context", {})
                    body = json.loads(res.content[0].text)
                    assert body["ok"] is False
                    assert body["error"]["code"] == "unauthenticated"
    finally:
        server.should_exit = True
        thread.join(timeout=5)
        app.dependency_overrides.clear()
