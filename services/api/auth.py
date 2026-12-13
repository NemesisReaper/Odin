"""Forge Invocation Token (FIT) verification and tenant provisioning.

Forge sends `Authorization: Bearer <FIT>` on every call to a remote. Per the Forge Remote
essentials page (https://developer.atlassian.com/platform/forge/remote/essentials/):
  * verify the signature against the Forge JWKS,
  * issuer must be `forge/invocation-token`,
  * audience must be our app id,
  * `app.id` must match an app id from a trusted source (our config), not the token,
  * `icLabel` present => Isolated Cloud invocation; JWKS URL comes from a template and the
    label must match ^[a-z0-9_-]{1,50}$ before being substituted.

The tenant is derived ONLY from verified site claims (`cloud_id` + `environment`), provisioned
on first verified request (with each product `installation_id` recorded in `tenant_installation`),
and returned as an internal UUID.
Any `tenant_id` supplied in query params, headers, or request body is ignored and audited.
"""

import asyncio
import json
import logging
import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Annotated, Any
from uuid import UUID

import httpx
import jwt
from fastapi import Depends, Request
from odin_evidence.audit import AuditWriter
from sqlalchemy import Engine
from sqlalchemy.exc import OperationalError

from services.api.config import Settings, get_settings
from services.api.db import (
    InstallationTenantMismatchError,
    get_engine,
    provision_tenant,
    tenant_transaction,
)
from services.api.errors import ApiError, ErrorCode
from services.api.log import bind_log_context, get_request_id, get_trace_id
from services.api.security import enforce_principal_rate_limit, enforce_tenant_rate_limit

log = logging.getLogger("odin.api.auth")

FIT_ISSUER = "forge/invocation-token"
ALLOWED_ALGORITHMS = ["RS256"]  # the live Forge JWKS publishes RS256 keys only
IC_LABEL_RE = re.compile(r"^[a-z0-9_-]{1,50}$")
_audit_writer = AuditWriter()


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


def get_db_engine() -> Engine:
    return get_engine()


TenantProvisioner = Callable[..., UUID]


def get_tenant_provisioner(
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> TenantProvisioner:
    def _provision(
        cloud_id: str,
        installation_id: str,
        site_url: str | None,
        environment: str,
        product: str = "unknown",
        api_base_url: str | None = None,
    ) -> UUID:
        return provision_tenant(
            engine,
            cloud_id=cloud_id,
            installation_id=installation_id,
            site_url=site_url,
            environment=environment,
            product=product,
            api_base_url=api_base_url,
        )

    return _provision


@dataclass(frozen=True)
class ForgeContext:
    """Verified invocation context. Everything here comes from the signed FIT."""

    tenant_id: UUID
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
    product: str = "unknown"

    @property
    def actor_type(self) -> str:
        return "user" if self.principal else "system"

    @property
    def actor_id(self) -> str:
        return self.principal or self.installation_id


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


def _infer_product(app: dict[str, Any], module: dict[str, Any]) -> tuple[str, str | None]:
    api_base_url = app.get("apiBaseUrl") if isinstance(app.get("apiBaseUrl"), str) else None
    if api_base_url:
        lower_url = api_base_url.lower()
        if "/ex/jira/" in lower_url:
            return "jira", api_base_url
        if "/ex/confluence/" in lower_url:
            return "confluence", api_base_url

    mod_type = str(module.get("type") or "").lower()
    mod_key = str(module.get("key") or "").lower()
    if mod_type.startswith("jira:") or "jira" in mod_key:
        return "jira", api_base_url
    if mod_type.startswith("confluence:") or "confluence" in mod_key:
        return "confluence", api_base_url

    installation = app.get("installation") if isinstance(app.get("installation"), dict) else {}
    raw_contexts = installation.get("contexts")
    if isinstance(raw_contexts, list):
        for item in raw_contexts:
            if not isinstance(item, dict):
                continue
            ari = str(item.get("contextAri") or item.get("ari") or "").lower()
            if ":jira:" in ari:
                return "jira", api_base_url
            if ":confluence:" in ari:
                return "confluence", api_base_url
    return "unknown", api_base_url


def _extract_cloud_id(claims: dict[str, Any], app: dict[str, Any]) -> str | None:
    context = claims.get("context") if isinstance(claims.get("context"), dict) else {}
    if isinstance(context.get("cloudId"), str) and context["cloudId"]:
        return context["cloudId"]
    installation = app.get("installation") if isinstance(app.get("installation"), dict) else {}
    raw_contexts = installation.get("contexts")
    contexts = raw_contexts if isinstance(raw_contexts, list) else []
    for item in contexts:
        if isinstance(item, dict) and isinstance(item.get("cloudId"), str) and item["cloudId"]:
            return item["cloudId"]
    return None


async def _detect_spoofed_tenant_sources(request: Request) -> list[str]:
    sources: list[str] = []
    if "tenant_id" in request.query_params:
        sources.append("query")
    if "x-tenant-id" in request.headers or "tenant-id" in request.headers:
        sources.append("header")
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        content_type = request.headers.get("content-type", "")
        if "application/json" in content_type.lower():
            raw = await request.body()
            if raw:
                try:
                    parsed = json.loads(raw)
                except ValueError:
                    parsed = None
                if isinstance(parsed, dict) and "tenant_id" in parsed:
                    sources.append("body")
    return sources


async def verify_forge_invocation_token(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    jwks: Annotated[JwksCache, Depends(get_jwks_cache)],
    provision: Annotated[TenantProvisioner, Depends(get_tenant_provisioner)],
    engine: Annotated[Engine, Depends(get_db_engine)],
) -> ForgeContext:
    if not settings.forge_app_id:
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
    if app.get("id") != settings.forge_app_id:
        raise _unauth("Token app.id mismatch")

    installation = app.get("installation") if isinstance(app.get("installation"), dict) else {}
    installation_id = app.get("installationId") or installation.get("id")
    if not isinstance(installation_id, str) or not installation_id:
        raise _unauth("Missing installation id")

    env = app.get("environment") if isinstance(app.get("environment"), dict) else {}
    module = app.get("module") if isinstance(app.get("module"), dict) else {}
    context = claims.get("context") if isinstance(claims.get("context"), dict) else {}

    cloud_id = _extract_cloud_id(claims, app)
    if not cloud_id:
        raise _unauth("Missing cloudId in verified token claims")
    environment_type = env.get("type") or "UNKNOWN"
    product, api_base_url = _infer_product(app, module)

    try:
        tenant_id = provision(
            cloud_id,
            installation_id,
            context.get("siteUrl"),
            environment_type,
            product,
            api_base_url,
        )
    except InstallationTenantMismatchError as exc:
        if exc.existing_tenant_id is not None:
            try:
                with tenant_transaction(engine, exc.existing_tenant_id) as audit_conn:
                    _audit_writer.record(
                        audit_conn,
                        tenant_id=exc.existing_tenant_id,
                        actor_type="user" if claims.get("principal") else "system",
                        actor_id=str(claims.get("principal") or installation_id),
                        action="auth.installation_tenant_mismatch",
                        target_type="tenant_installation",
                        target_id=installation_id,
                        outcome="denied",
                        trace_id=get_trace_id(),
                        request_id=get_request_id(),
                        payload={
                            "claimed_cloud_id": cloud_id,
                            "claimed_environment": environment_type,
                            "method": request.method,
                            "path": request.url.path,
                        },
                    )
            except Exception:  # noqa: BLE001 - still reject even if audit insert fails
                log.warning(
                    "failed to persist installation_tenant_mismatch audit event",
                    extra={"fields": {"installation_id": installation_id}},
                )
        raise ApiError(
            ErrorCode.PERMISSION_DENIED,
            "Installation is already linked to a different site tenant",
        ) from exc
    except OperationalError as exc:
        raise ApiError(
            ErrorCode.SOURCE_UNAVAILABLE,
            "Database temporarily unavailable; please retry",
        ) from exc

    ctx = ForgeContext(
        tenant_id=tenant_id,
        app_id=app["id"],
        installation_id=installation_id,
        environment_type=environment_type,
        environment_id=env.get("id"),
        app_version=app.get("appVersion"),
        module_type=module.get("type"),
        module_key=module.get("key"),
        cloud_id=cloud_id,
        workspace_id=context.get("workspaceId"),
        site_url=context.get("siteUrl"),
        principal=claims.get("principal"),
        claims=claims,
        product=product,
    )
    bind_log_context(
        tenant_id=str(ctx.tenant_id),
        installation_id=ctx.installation_id,
        cloud_id=ctx.cloud_id,
    )

    # Per-principal and per-tenant rate limiting (check principal first so one noisy user
    # cannot exhaust the shared tenant bucket). Authenticated traffic is NEVER keyed on IP.
    if ctx.principal:
        enforce_principal_rate_limit(
            ctx.tenant_id,
            ctx.principal,
            bucket="general",
            limit=settings.rate_limit_per_principal_per_minute,
            window_seconds=60.0,
            enabled=settings.rate_limit_enabled,
        )
    enforce_tenant_rate_limit(
        ctx.tenant_id,
        bucket="general",
        limit=settings.rate_limit_per_tenant_per_minute,
        window_seconds=60.0,
        enabled=settings.rate_limit_enabled,
    )
    if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
        if ctx.principal:
            enforce_principal_rate_limit(
                ctx.tenant_id,
                ctx.principal,
                bucket="mutation",
                limit=settings.rate_limit_mutation_per_principal_per_minute,
                window_seconds=60.0,
                enabled=settings.rate_limit_enabled,
            )
        enforce_tenant_rate_limit(
            ctx.tenant_id,
            bucket="mutation",
            limit=settings.rate_limit_mutation_per_tenant_per_minute,
            window_seconds=60.0,
            enabled=settings.rate_limit_enabled,
        )

    spoof_sources = await _detect_spoofed_tenant_sources(request)
    if spoof_sources:
        try:
            with tenant_transaction(engine, ctx.tenant_id) as audit_conn:
                _audit_writer.record(
                    audit_conn,
                    tenant_id=ctx.tenant_id,
                    actor_type=ctx.actor_type,
                    actor_id=ctx.actor_id,
                    action="auth.spoofed_tenant_id_ignored",
                    target_type="tenant",
                    target_id=str(ctx.tenant_id),
                    outcome="denied",
                    trace_id=get_trace_id(),
                    request_id=get_request_id(),
                    payload={
                        "sources": spoof_sources,
                        "method": request.method,
                        "path": request.url.path,
                    },
                )
        except Exception:  # noqa: BLE001 - unit tests without DB still ignore spoofed tenant_id
            log.warning(
                "failed to persist spoofed tenant_id audit event",
                extra={"fields": {"sources": spoof_sources}},
            )

    return ctx


ForgeAuth = Annotated[ForgeContext, Depends(verify_forge_invocation_token)]
