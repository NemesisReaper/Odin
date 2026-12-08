"""Forge Invocation Token (FIT) verification.

Forge sends `Authorization: Bearer <FIT>` on every call to a remote. Per the Forge Remote
essentials page (https://developer.atlassian.com/platform/forge/remote/essentials/):
  * verify the signature against the Forge JWKS,
  * issuer must be `forge/invocation-token`,
  * audience must be our app id,
  * `app.id` must match an app id from a trusted source (our config), not the token,
  * `icLabel` present => Isolated Cloud invocation; JWKS URL comes from a template and the
    label must match ^[a-z0-9_-]{1,50}$ before being substituted.

The tenant is derived ONLY from verified claims; request bodies and query strings are
never consulted.
"""

import asyncio
import logging
import re
import time
from dataclasses import dataclass
from typing import Annotated, Any

import httpx
import jwt
from fastapi import Depends, Request

from services.api.config import Settings, get_settings
from services.api.errors import ApiError, ErrorCode
from services.api.log import bind_log_context

log = logging.getLogger("odin.api.auth")

FIT_ISSUER = "forge/invocation-token"
ALLOWED_ALGORITHMS = ["RS256"]  # the live Forge JWKS publishes RS256 keys only
IC_LABEL_RE = re.compile(r"^[a-z0-9_-]{1,50}$")


class JwksCache:
    """Caches JWKS per URL; refetches on TTL expiry or on an unknown `kid` (rotation)."""

    def __init__(
        self,
        ttl_seconds: int = 3600,
        min_refresh_interval_seconds: int = 30,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._ttl = ttl_seconds
        self._min_refresh = min_refresh_interval_seconds
        self._transport = transport
        self._keys: dict[str, dict[str, Any]] = {}  # url -> {kid: PyJWK}
        self._fetched_at: dict[str, float] = {}
        self._lock = asyncio.Lock()

    async def _fetch(self, url: str) -> None:
        async with httpx.AsyncClient(transport=self._transport, timeout=5.0) as client:
            resp = await client.get(url)
            resp.raise_for_status()
            data = resp.json()
        keys: dict[str, Any] = {}
        for jwk in data.get("keys", []):
            if jwk.get("kid") and jwk.get("kty") == "RSA":
                keys[jwk["kid"]] = jwt.PyJWK.from_dict(jwk)
        self._keys[url] = keys
        self._fetched_at[url] = time.monotonic()
        log.info("jwks refreshed", extra={"fields": {"jwks_url": url, "keys": len(keys)}})

    async def get_key(self, url: str, kid: str) -> Any:
        now = time.monotonic()
        fetched = self._fetched_at.get(url)
        stale = fetched is None or now - fetched > self._ttl
        if not stale and kid in self._keys.get(url, {}):
            return self._keys[url][kid]
        async with self._lock:
            fetched = self._fetched_at.get(url)
            stale = fetched is None or time.monotonic() - fetched > self._ttl
            unknown = kid not in self._keys.get(url, {})
            can_refresh = fetched is None or time.monotonic() - fetched >= self._min_refresh
            if stale or (unknown and can_refresh):
                try:
                    await self._fetch(url)
                except (httpx.HTTPError, ValueError) as exc:
                    log.warning("jwks fetch failed", extra={"fields": {"error": str(exc)}})
                    if url not in self._keys:
                        raise ApiError(
                            ErrorCode.SOURCE_UNAVAILABLE, "Unable to fetch signing keys"
                        ) from exc
        key = self._keys.get(url, {}).get(kid)
        if key is None:
            raise ApiError(ErrorCode.UNAUTHENTICATED, "Unknown signing key")
        return key


_jwks_cache: JwksCache | None = None


def get_jwks_cache(settings: Annotated[Settings, Depends(get_settings)]) -> JwksCache:
    global _jwks_cache
    if _jwks_cache is None:
        _jwks_cache = JwksCache(
            settings.jwks_cache_ttl_seconds, settings.jwks_min_refresh_interval_seconds
        )
    return _jwks_cache


@dataclass(frozen=True)
class ForgeContext:
    """Verified invocation context. Everything here comes from the signed FIT."""

    app_id: str
    installation_id: str
    environment_type: str | None
    environment_id: str | None
    app_version: str | None
    module_type: str | None
    module_key: str | None
    cloud_id: str | None
    workspace_id: str | None
    site_url: str | None
    principal: str | None
    claims: dict[str, Any]


def _unauth(message: str) -> ApiError:
    return ApiError(ErrorCode.UNAUTHENTICATED, message)


def _jwks_url_for(unverified_claims: dict[str, Any], settings: Settings) -> str:
    ic_label = unverified_claims.get("icLabel")
    if ic_label is None:
        return settings.forge_jwks_url
    # Isolated Cloud. TODO(verify): template is only provided during IC onboarding.
    if not settings.forge_ic_jwks_url_template:
        raise _unauth("Isolated Cloud invocations are not supported by this deployment")
    if not isinstance(ic_label, str) or not IC_LABEL_RE.match(ic_label):
        raise _unauth("Invalid icLabel")
    return settings.forge_ic_jwks_url_template.replace("{IC_LABEL}", ic_label)


def _bearer(request: Request) -> str:
    header = request.headers.get("authorization")
    if not header:
        raise _unauth("Missing Authorization header")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise _unauth("Authorization header must be 'Bearer <token>'")
    return token.strip()


async def verify_forge_invocation_token(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    jwks: Annotated[JwksCache, Depends(get_jwks_cache)],
) -> ForgeContext:
    if not settings.forge_app_id:
        # Fail closed: without a trusted app id we cannot check audience / app.id.
        log.error("FORGE_APP_ID is not configured")
        raise ApiError(ErrorCode.INTERNAL, "Server is not configured")

    token = _bearer(request)
    try:
        header = jwt.get_unverified_header(token)
        unverified = jwt.decode(token, options={"verify_signature": False})
    except jwt.PyJWTError as exc:
        raise _unauth("Malformed token") from exc

    kid = header.get("kid")
    if not kid or header.get("alg") not in ALLOWED_ALGORITHMS:
        raise _unauth("Unsupported token header")

    key = await jwks.get_key(_jwks_url_for(unverified, settings), kid)
    try:
        claims = jwt.decode(
            token,
            key=key,
            algorithms=ALLOWED_ALGORITHMS,
            audience=settings.forge_app_id,
            issuer=FIT_ISSUER,
            leeway=settings.jwt_leeway_seconds,
            options={"require": ["exp", "iat", "iss", "aud"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise _unauth("Token expired") from exc
    except jwt.InvalidAudienceError as exc:
        raise _unauth("Token audience mismatch") from exc
    except jwt.InvalidIssuerError as exc:
        raise _unauth("Token issuer mismatch") from exc
    except jwt.InvalidSignatureError as exc:
        raise _unauth("Invalid token signature") from exc
    except jwt.PyJWTError as exc:
        raise _unauth("Invalid token") from exc

    app = claims.get("app")
    if not isinstance(app, dict):
        raise _unauth("Missing app claim")
    # Compare with config, never with another value from the token.
    if app.get("id") != settings.forge_app_id:
        raise _unauth("Token app.id mismatch")

    installation = app.get("installation") if isinstance(app.get("installation"), dict) else {}
    installation_id = app.get("installationId") or installation.get("id")
    if not isinstance(installation_id, str) or not installation_id:
        raise _unauth("Missing installation id")

    env = app.get("environment") if isinstance(app.get("environment"), dict) else {}
    module = app.get("module") if isinstance(app.get("module"), dict) else {}
    context = claims.get("context") if isinstance(claims.get("context"), dict) else {}

    ctx = ForgeContext(
        app_id=app["id"],
        installation_id=installation_id,
        environment_type=env.get("type"),
        environment_id=env.get("id"),
        app_version=app.get("appVersion"),
        module_type=module.get("type"),
        module_key=module.get("key"),
        cloud_id=context.get("cloudId"),
        workspace_id=context.get("workspaceId"),
        site_url=context.get("siteUrl"),
        principal=claims.get("principal"),
        claims=claims,
    )
    bind_log_context(installation_id=ctx.installation_id, cloud_id=ctx.cloud_id)
    return ctx


ForgeAuth = Annotated[ForgeContext, Depends(verify_forge_invocation_token)]
