"""Production security hardening: rate limits, request caps, timeouts, headers, and metrics.

Rate-limiting policy:
  * Authenticated Forge traffic arrives from shared Atlassian egress IPs, so it is NEVER
    rate-limited by source IP; it is keyed on verified `(tenant_id)` and `(tenant_id, principal)`.
  * Unauthenticated traffic (and failed-auth 401 floods) is bounded by a generous per-IP ceiling.
  * `X-Forwarded-For` is ONLY trusted when the direct peer IP is in `TRUSTED_PROXY_CIDRS`
    (e.g., Caddy on the private compose network). Client-supplied `X-Forwarded-For` from
    untrusted peers is ignored so spoofing cannot change the IP rate-limit bucket.
"""

import asyncio
import ipaddress
import math
import threading
import time
from collections import defaultdict, deque
from typing import Any
from uuid import UUID

from starlette.middleware.base import BaseHTTPMiddleware, RequestResponseEndpoint
from starlette.requests import Request
from starlette.responses import Response

from services.api.config import get_settings
from services.api.errors import ApiError, ErrorCode, error_response


class SlidingWindowLimiter:
    """Thread-safe sliding-window rate limiter (per IP, per tenant, per principal, per budget)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._hits: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str, *, limit: int, window_seconds: float) -> tuple[bool, int]:
        if limit <= 0:
            return True, 0
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            q = self._hits[key]
            while q and q[0] <= cutoff:
                q.popleft()
            if len(q) >= limit:
                retry_after = max(1, math.ceil(q[0] + window_seconds - now))
                return False, retry_after
            q.append(now)
            return True, 0

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


class MetricsCollector:
    """Lightweight in-memory request count & latency tracker for `/internal/metrics`."""

    def __init__(self, max_samples: int = 2000) -> None:
        self._lock = threading.Lock()
        self._max_samples = max_samples
        self._total = 0
        self._by_status: dict[str, int] = defaultdict(int)
        self._by_path: dict[str, int] = defaultdict(int)
        self._latencies_ms: deque[float] = deque(maxlen=max_samples)
        self._audit_verify_failures = 0

    def record_request(self, *, method: str, path: str, status: int, duration_ms: float) -> None:
        with self._lock:
            self._total += 1
            self._by_status[str(status)] += 1
            self._by_path[f"{method} {path}"] += 1
            self._latencies_ms.append(duration_ms)

    def record_audit_verify_result(self, *, ok: bool) -> None:
        with self._lock:
            if not ok:
                self._audit_verify_failures += 1

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            samples = sorted(self._latencies_ms)
            count = len(samples)
            p50 = samples[int(0.50 * (count - 1))] if count else 0.0
            p95 = samples[int(0.95 * (count - 1))] if count else 0.0
            return {
                "requests_total": self._total,
                "requests_by_status": dict(self._by_status),
                "latency_ms": {
                    "samples": count,
                    "p50": round(p50, 2),
                    "p95": round(p95, 2),
                },
                "audit_verify_failures": self._audit_verify_failures,
            }

    def reset(self) -> None:
        with self._lock:
            self._total = 0
            self._by_status.clear()
            self._by_path.clear()
            self._latencies_ms.clear()
            self._audit_verify_failures = 0


rate_limiter = SlidingWindowLimiter()
metrics = MetricsCollector()

_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
}

_RATE_LIMIT_EXEMPT_PATHS = frozenset({"/health", "/ready"})


def _is_trusted_proxy(peer_host: str, trusted_cidrs_csv: str) -> bool:
    if not trusted_cidrs_csv or not peer_host:
        return False
    try:
        peer_ip = ipaddress.ip_address(peer_host)
    except ValueError:
        return False
    for raw in trusted_cidrs_csv.split(","):
        cidr = raw.strip()
        if not cidr:
            continue
        try:
            if peer_ip in ipaddress.ip_network(cidr, strict=False):
                return True
        except ValueError:
            continue
    return False


def client_ip(request: Request, *, trusted_proxy_cidrs: str = "") -> str:
    """Resolve client IP. Trusts `X-Forwarded-For` ONLY when peer is in `trusted_proxy_cidrs`."""
    peer = request.client.host if (request.client and request.client.host) else "unknown"
    if _is_trusted_proxy(peer, trusted_proxy_cidrs):
        forwarded = request.headers.get("x-forwarded-for")
        if forwarded:
            # Caddy strips any client-supplied X-Forwarded-For and sets `{remote_host}`.
            # Taking the last entry guarantees a spoofed prefix cannot override Caddy's value.
            candidate = forwarded.split(",")[-1].strip()
            if candidate:
                return candidate
    return peer


def enforce_tenant_rate_limit(
    tenant_id: UUID,
    *,
    bucket: str,
    limit: int,
    window_seconds: float,
    enabled: bool = True,
) -> None:
    if not enabled:
        return
    allowed, retry_after = rate_limiter.check(
        f"tenant:{tenant_id}:{bucket}",
        limit=limit,
        window_seconds=window_seconds,
    )
    if not allowed:
        raise ApiError(
            ErrorCode.RATE_LIMITED,
            f"Rate limit exceeded for tenant ({bucket})",
            details={"scope": "tenant", "bucket": bucket, "retry_after_seconds": retry_after},
        )


def enforce_principal_rate_limit(
    tenant_id: UUID,
    principal: str,
    *,
    bucket: str,
    limit: int,
    window_seconds: float,
    enabled: bool = True,
) -> None:
    if not enabled or not principal:
        return
    allowed, retry_after = rate_limiter.check(
        f"principal:{tenant_id}:{principal}:{bucket}",
        limit=limit,
        window_seconds=window_seconds,
    )
    if not allowed:
        raise ApiError(
            ErrorCode.RATE_LIMITED,
            f"Rate limit exceeded for principal ({bucket})",
            details={"scope": "principal", "bucket": bucket, "retry_after_seconds": retry_after},
        )


def _has_bearer_header(request: Request) -> bool:
    auth = request.headers.get("authorization", "")
    return auth.lower().startswith("bearer ") and len(auth) > 7


class SecurityHardeningMiddleware(BaseHTTPMiddleware):
    """Enforces request size cap, unauthenticated per-IP limits, timeouts, and security headers."""

    async def dispatch(self, request: Request, call_next: RequestResponseEndpoint) -> Response:
        settings_provider = request.app.dependency_overrides.get(get_settings, get_settings)
        settings = settings_provider()
        started = time.perf_counter()
        path = request.url.path

        # 1. Request size cap via Content-Length.
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                if int(content_length) > settings.request_max_bytes:
                    resp = error_response(
                        ErrorCode.PAYLOAD_TOO_LARGE,
                        f"Request body exceeds limit of {settings.request_max_bytes} bytes",
                    )
                    for k, v in _SECURITY_HEADERS.items():
                        resp.headers.setdefault(k, v)
                    return resp
            except ValueError:
                pass

        # 2. Per-IP ceiling ONLY for unauthenticated requests (requests without Bearer header).
        # Authenticated Forge traffic arrives from shared Atlassian egress IPs and is rate-limited
        # strictly by verified tenant_id and principal after FIT verification.
        has_bearer = _has_bearer_header(request)
        ip = client_ip(request, trusted_proxy_cidrs=settings.trusted_proxy_cidrs)
        if settings.rate_limit_enabled and path not in _RATE_LIMIT_EXEMPT_PATHS and not has_bearer:
            allowed, retry_after = rate_limiter.check(
                f"unauth-ip:{ip}",
                limit=settings.rate_limit_unauth_per_ip_per_minute,
                window_seconds=60.0,
            )
            if not allowed:
                resp = error_response(
                    ErrorCode.RATE_LIMITED,
                    "Too many unauthenticated requests from this IP address",
                    details={"scope": "ip", "retry_after_seconds": retry_after},
                    extra_headers={"Retry-After": str(retry_after)},
                )
                for k, v in _SECURITY_HEADERS.items():
                    resp.headers.setdefault(k, v)
                return resp

        # 3. Execute downstream with global timeout.
        try:
            response = await asyncio.wait_for(
                call_next(request),
                timeout=settings.request_timeout_seconds,
            )
        except TimeoutError:
            response = error_response(
                ErrorCode.REQUEST_TIMEOUT,
                "Request timed out",
            )

        # If a Bearer token was supplied but rejected as 401 (unauthenticated flood),
        # charge the unauthenticated per-IP bucket so spoofed-token floods are also bounded.
        if (
            settings.rate_limit_enabled
            and has_bearer
            and response.status_code == 401
            and path not in _RATE_LIMIT_EXEMPT_PATHS
        ):
            allowed, retry_after = rate_limiter.check(
                f"unauth-ip:{ip}",
                limit=settings.rate_limit_unauth_per_ip_per_minute,
                window_seconds=60.0,
            )
            if not allowed:
                response = error_response(
                    ErrorCode.RATE_LIMITED,
                    "Too many unauthenticated requests from this IP address",
                    details={"scope": "ip", "retry_after_seconds": retry_after},
                    extra_headers={"Retry-After": str(retry_after)},
                )

        for k, v in _SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)

        duration_ms = (time.perf_counter() - started) * 1000.0
        if path != "/health":
            metrics.record_request(
                method=request.method,
                path=path,
                status=response.status_code,
                duration_ms=duration_ms,
            )
        return response
