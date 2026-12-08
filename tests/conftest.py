"""Shared DB and FIT helpers for integration and security tests against real Postgres."""

import json
import os
import time
from uuid import UUID, uuid4

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from jwt.algorithms import RSAAlgorithm
from sqlalchemy import Engine, create_engine

APP_ID = "ari:cloud:ecosystem::app/b83d664b-4008-4822-ad67-b1c690ba1fec"
JWKS_URL = "https://jwks.test/.well-known/jwks.json"
KID = "forge/invocation-token/test-m1"

TEST_DATABASE_URL = os.environ.get(
    "TEST_DATABASE_URL",
    "postgresql+psycopg://odin_app:change-me-locally@localhost:5432/odin",
)
TEST_MIGRATION_DATABASE_URL = os.environ.get(
    "TEST_MIGRATION_DATABASE_URL",
    "postgresql+psycopg://odin:change-me-locally@localhost:5432/odin",
)
TEST_MAINT_DATABASE_URL = os.environ.get(
    "TEST_MAINT_DATABASE_URL",
    "postgresql+psycopg://odin_audit_maint:change-me-locally@localhost:5432/odin",
)

SIGNING_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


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
    principal: str = "557058:test-user",
    site_url: str = "https://test.atlassian.net",
    environment: str = "DEVELOPMENT",
) -> str:
    now = int(time.time())
    claims = {
        "app": {
            "id": APP_ID,
            "appVersion": "3.0.0",
            "installationId": installation_id,
            "installation": {"id": installation_id, "contexts": []},
            "environment": {
                "type": environment,
                "id": f"ari:cloud:ecosystem::environment/{uuid4()}",
            },
            "module": {"type": "jira:issuePanel", "key": "jira-issue-panel"},
        },
        "context": {"cloudId": cloud_id, "siteUrl": site_url},
        "principal": principal,
        "aud": APP_ID,
        "iss": "forge/invocation-token",
        "iat": now,
        "nbf": now,
        "exp": now + 60,
        "jti": str(uuid4()),
    }
    return jwt.encode(claims, SIGNING_KEY, algorithm="RS256", headers={"kid": KID})


def unique_tenant_claims(label: str) -> tuple[str, str]:
    suffix = uuid4().hex[:12]
    return f"cloud-{label}-{suffix}", f"ari:cloud:ecosystem::installation/{label}-{suffix}"


@pytest.fixture(scope="session")
def app_engine() -> Engine:
    engine = create_engine(TEST_DATABASE_URL, pool_pre_ping=True)
    yield engine
    engine.dispose()


@pytest.fixture(scope="session")
def owner_engine() -> Engine:
    engine = create_engine(TEST_MIGRATION_DATABASE_URL, pool_pre_ping=True)
    yield engine
    engine.dispose()


@pytest.fixture(scope="session")
def maint_engine() -> Engine:
    engine = create_engine(TEST_MAINT_DATABASE_URL, pool_pre_ping=True)
    yield engine
    engine.dispose()


def tenant_uuid_from_str(val: str) -> UUID:
    return UUID(val)
