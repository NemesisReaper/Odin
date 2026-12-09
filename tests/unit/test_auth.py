"""Unit tests for verify_forge_invocation_token.

A throwaway RSA keypair signs test tokens; the JWKS endpoint is mocked with
httpx.MockTransport, so no network is used.
"""

import json
import time
from collections.abc import Callable
from uuid import UUID

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient
from jwt.algorithms import RSAAlgorithm

from services.api.auth import JwksCache, get_jwks_cache, get_tenant_provisioner
from services.api.config import Settings, get_settings
from services.api.main import app

APP_ID = "ari:cloud:ecosystem::app/00000000-0000-0000-0000-000000000001"
TENANT_UUID = UUID("11111111-1111-1111-1111-111111111111")
JWKS_URL = "https://jwks.test/.well-known/jwks.json"
KID = "forge/invocation-token/test-key"


def _keypair() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


SIGNING_KEY = _keypair()
OTHER_KEY = _keypair()


def _jwks_body() -> dict:
    jwk = json.loads(RSAAlgorithm.to_jwk(SIGNING_KEY.public_key()))
    jwk.update({"kid": KID, "alg": "RS256", "use": "sig"})
    return {"keys": [jwk]}


def _claims(**overrides: object) -> dict:
    now = int(time.time())
    claims = {
        "app": {
            "id": APP_ID,
            "appVersion": "2.0.0",
            "installationId": "ari:cloud:ecosystem::installation/abc",
            "installation": {"id": "ari:cloud:ecosystem::installation/abc", "contexts": []},
            "environment": {"type": "DEVELOPMENT", "id": "ari:cloud:ecosystem::environment/x/y"},
            "module": {"type": "jira:issuePanel", "key": "jira-issue-panel"},
        },
        "context": {"cloudId": "cloud-123", "siteUrl": "https://example.atlassian.net"},
        "principal": "557058:user",
        "aud": APP_ID,
        "iss": "forge/invocation-token",
        "iat": now,
        "nbf": now,
        "exp": now + 25,
        "jti": "test",
    }
    claims.update(overrides)
    return claims


def _token(claims: dict | None = None, key: rsa.RSAPrivateKey = SIGNING_KEY) -> str:
    return jwt.encode(claims or _claims(), key, algorithm="RS256", headers={"kid": KID})


@pytest.fixture
def jwks_calls() -> list[str]:
    return []


@pytest.fixture
def client(jwks_calls: list[str]) -> Callable[..., TestClient]:
    def handler(request: httpx.Request) -> httpx.Response:
        jwks_calls.append(str(request.url))
        return httpx.Response(200, json=_jwks_body())

    settings = Settings(
        forge_app_id=APP_ID, forge_jwks_url=JWKS_URL, jwt_leeway_seconds=0, _env_file=None
    )
    cache = JwksCache(transport=httpx.MockTransport(handler))
    app.dependency_overrides[get_settings] = lambda: settings
    app.dependency_overrides[get_jwks_cache] = lambda: cache
    app.dependency_overrides[get_tenant_provisioner] = lambda: lambda *_args, **_kwargs: TENANT_UUID
    yield TestClient(app)
    app.dependency_overrides.clear()


def _get(client: TestClient, token: str | None):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return client.get("/v1/whoami", headers=headers)


def _assert_unauth(resp: httpx.Response) -> None:
    assert resp.status_code == 401
    body = resp.json()
    assert body["error"]["code"] == "unauthenticated"
    assert body["error"]["trace_id"] == resp.headers["x-trace-id"]


def test_valid_token(client: TestClient, jwks_calls: list[str]) -> None:
    resp = _get(client, _token())
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["tenant"]["installation_id"] == "ari:cloud:ecosystem::installation/abc"
    assert body["tenant"]["cloud_id"] == "cloud-123"
    assert body["app"]["id"] == APP_ID
    assert body["principal"] == "557058:user"
    # Second call is served from the JWKS cache.
    assert _get(client, _token()).status_code == 200
    assert jwks_calls == [JWKS_URL]


def test_expired_token(client: TestClient) -> None:
    now = int(time.time())
    _assert_unauth(_get(client, _token(_claims(iat=now - 120, nbf=now - 120, exp=now - 60))))


def test_wrong_audience(client: TestClient) -> None:
    _assert_unauth(_get(client, _token(_claims(aud="ari:cloud:ecosystem::app/someone-else"))))


def test_wrong_issuer(client: TestClient) -> None:
    _assert_unauth(_get(client, _token(_claims(iss="evil/issuer"))))


def test_bad_signature(client: TestClient) -> None:
    _assert_unauth(_get(client, _token(key=OTHER_KEY)))


def test_missing_header(client: TestClient) -> None:
    resp = _get(client, None)
    _assert_unauth(resp)
    assert resp.headers["www-authenticate"] == "Bearer"


# Extra hardening cases beyond the required six.


def test_app_id_claim_must_match_config(client: TestClient) -> None:
    claims = _claims()
    claims["app"] = {**claims["app"], "id": "ari:cloud:ecosystem::app/other"}
    _assert_unauth(_get(client, _token(claims)))


def test_ic_label_rejected_without_template(client: TestClient, jwks_calls: list[str]) -> None:
    _assert_unauth(_get(client, _token(_claims(icLabel="orange"))))
    assert jwks_calls == []


def test_tenant_ignores_query_string(client: TestClient) -> None:
    resp = client.get(
        "/v1/whoami?installation_id=spoofed&cloud_id=spoofed",
        headers={"Authorization": f"Bearer {_token()}"},
    )
    assert resp.json()["tenant"]["cloud_id"] == "cloud-123"
