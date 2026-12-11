"""Shared DB and FIT helpers for integration and security tests against real Postgres.

Tests ALWAYS target the dedicated `odin_test` database and NEVER touch the dev `odin` DB.
The session-scoped `_ensure_test_database` fixture creates `odin_test` if missing, enables
`pgvector`, and runs Alembic migrations as the owner role.
"""

import json
import os
import time
from pathlib import Path
from uuid import UUID, uuid4

import httpx
import jwt
import pytest
from alembic import command as alembic_command
from alembic.config import Config as AlembicConfig
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
from sqlalchemy import Engine, create_engine, text
from sqlalchemy.engine import make_url

REPO_ROOT = Path(__file__).resolve().parents[1]
ALEMBIC_INI = REPO_ROOT / "infra" / "migrations" / "alembic.ini"
REQUIRED_TEST_DB_NAME = "odin_test"

APP_ID = "ari:cloud:ecosystem::app/b83d664b-4008-4822-ad67-b1c690ba1fec"
JWKS_URL = "https://jwks.test/.well-known/jwks.json"
KID = "forge/invocation-token/test-m1"

TEST_DATABASE_URL = os.environ.get(
    "TEST_DATABASE_URL",
    f"postgresql+psycopg://odin_app:change-me-locally@localhost:5432/{REQUIRED_TEST_DB_NAME}",
)
TEST_MIGRATION_DATABASE_URL = os.environ.get(
    "TEST_MIGRATION_DATABASE_URL",
    f"postgresql+psycopg://odin:change-me-locally@localhost:5432/{REQUIRED_TEST_DB_NAME}",
)
TEST_MAINT_DATABASE_URL = os.environ.get(
    "TEST_MAINT_DATABASE_URL",
    f"postgresql+psycopg://odin_audit_maint:change-me-locally@localhost:5432/{REQUIRED_TEST_DB_NAME}",
)

SIGNING_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def assert_test_database_name(url: str, *, expected: str = REQUIRED_TEST_DB_NAME) -> str:
    """Refuse to run tests if `url` does not point to the dedicated test database."""
    parsed = make_url(url)
    if parsed.database != expected:
        raise RuntimeError(
            f"Refusing to run tests against non-test database {parsed.database!r}; "
            f"expected {expected!r}. Set TEST_*_DATABASE_URL to point to {expected!r}."
        )
    return parsed.database


def pytest_configure(config: pytest.Config) -> None:  # noqa: ARG001
    for url in (TEST_DATABASE_URL, TEST_MIGRATION_DATABASE_URL, TEST_MAINT_DATABASE_URL):
        assert_test_database_name(url)


def ensure_test_database_ready() -> None:
    """Create `odin_test` if missing, enable pgvector, and migrate to head as owner."""
    for url in (TEST_DATABASE_URL, TEST_MIGRATION_DATABASE_URL, TEST_MAINT_DATABASE_URL):
        assert_test_database_name(url)

    owner_url = make_url(TEST_MIGRATION_DATABASE_URL)
    admin_url = owner_url.set(database="postgres")
    admin_engine = create_engine(admin_url, isolation_level="AUTOCOMMIT", pool_pre_ping=True)
    try:
        with admin_engine.connect() as conn:
            exists = conn.execute(
                text("SELECT 1 FROM pg_database WHERE datname = :db"),
                {"db": REQUIRED_TEST_DB_NAME},
            ).scalar_one_or_none()
            if not exists:
                owner_role = owner_url.username or "odin"
                conn.execute(
                    text(f'CREATE DATABASE "{REQUIRED_TEST_DB_NAME}" OWNER "{owner_role}"')
                )
    finally:
        admin_engine.dispose()

    test_owner_engine = create_engine(TEST_MIGRATION_DATABASE_URL, pool_pre_ping=True)
    try:
        with test_owner_engine.begin() as conn:
            conn.execute(text("CREATE EXTENSION IF NOT EXISTS vector;"))
    finally:
        test_owner_engine.dispose()

    prev = os.environ.get("MIGRATION_DATABASE_URL")
    os.environ["MIGRATION_DATABASE_URL"] = TEST_MIGRATION_DATABASE_URL
    try:
        alembic_cfg = AlembicConfig(str(ALEMBIC_INI))
        alembic_command.upgrade(alembic_cfg, "head")
    finally:
        if prev is None:
            os.environ.pop("MIGRATION_DATABASE_URL", None)
        else:
            os.environ["MIGRATION_DATABASE_URL"] = prev


def make_jwks_transport() -> httpx.MockTransport:
    jwk = json.loads(RSAAlgorithm.to_jwk(SIGNING_KEY.public_key()))
    jwk.update({"kid": KID, "alg": "RS256", "use": "sig"})
    body = {"keys": [jwk]}

    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=body)

    return httpx.MockTransport(handler)


def make_fit_token(
    *,
    cloud_id: str,
    installation_id: str,
    principal: str | None = "557058:test-user",
    site_url: str = "https://test.atlassian.net",
    environment: str = "DEVELOPMENT",
    module_type: str = "jira:issuePanel",
    module_key: str = "jira-issue-panel",
    api_base_url: str | None = None,
) -> str:
    now = int(time.time())
    app_claim: dict[str, object] = {
        "id": APP_ID,
        "appVersion": "4.2.0",
        "installationId": installation_id,
        "installation": {"id": installation_id, "contexts": []},
        "environment": {
            "type": environment,
            "id": f"ari:cloud:ecosystem::environment/{uuid4()}",
        },
        "module": {"type": module_type, "key": module_key},
    }
    if api_base_url is not None:
        app_claim["apiBaseUrl"] = api_base_url

    claims: dict[str, object] = {
        "app": app_claim,
        "context": {"cloudId": cloud_id, "siteUrl": site_url},
        "aud": APP_ID,
        "iss": "forge/invocation-token",
        "iat": now,
        "nbf": now,
        "exp": now + 60,
        "jti": str(uuid4()),
    }
    if principal is not None:
        claims["principal"] = principal
    return jwt.encode(claims, SIGNING_KEY, algorithm="RS256", headers={"kid": KID})


def unique_tenant_claims(label: str) -> tuple[str, str]:
    suffix = uuid4().hex[:12]
    return f"cloud-{label}-{suffix}", f"ari:cloud:ecosystem::installation/{label}-{suffix}"


@pytest.fixture(scope="session")
def test_db_ready() -> None:
    ensure_test_database_ready()


@pytest.fixture(scope="session")
def app_engine(test_db_ready: None) -> Engine:  # noqa: ARG001
    engine = create_engine(TEST_DATABASE_URL, pool_pre_ping=True)
    yield engine
    engine.dispose()


@pytest.fixture(scope="session")
def owner_engine(test_db_ready: None) -> Engine:  # noqa: ARG001
    engine = create_engine(TEST_MIGRATION_DATABASE_URL, pool_pre_ping=True)
    yield engine
    engine.dispose()


@pytest.fixture(scope="session")
def maint_engine(test_db_ready: None) -> Engine:  # noqa: ARG001
    engine = create_engine(TEST_MAINT_DATABASE_URL, pool_pre_ping=True)
    yield engine
    engine.dispose()


def tenant_uuid_from_str(val: str) -> UUID:
    return UUID(val)


@pytest.fixture(autouse=True)
def _reset_rate_limiter_and_metrics() -> None:
    from services.api.security import metrics, rate_limiter

    rate_limiter.reset()
    metrics.reset()
