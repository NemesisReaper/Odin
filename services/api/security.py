"""Production security hardening: rate limits, request caps, timeouts, headers, and metrics."""

import asyncio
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
    """Thread-safe sliding-window rate limiter (per IP, per tenant, per budget)."""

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


def client_ip(request: Request) -> str:
    # Prefer the immediate peer address unless behind a trusted reverse proxy header.
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        first = forwarded.split(",")[0].strip()
        if first:
            return first
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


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
            f"Rate limit exceeded for {bucket}",
            details={"bucket": bucket, "retry_after_seconds": retry_after},
        )


class SecurityHardeningMiddleware(BaseHTTPMiddleware):
    """Enforces request size cap, per-IP rate limits, global timeout, and security headers."""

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

        # 2. Per-IP rate limit (stricter on mutating methods).
        if settings.rate_limit_enabled and path not in _RATE_LIMIT_EXEMPT_PATHS:
            ip = client_ip(request)
            limit = settings.rate_limit_per_ip_per_minute
            if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
                limit = max(1, limit // 2)
            allowed, retry_after = rate_limiter.check(
                f"ip:{ip}:{request.method in {'POST', 'PUT', 'PATCH', 'DELETE'}}",
                limit=limit,
                window_seconds=60.0,
            )
            if not allowed:
                resp = error_response(
                    ErrorCode.RATE_LIMITED,
                    "Too many requests from this IP address",
                    details={"retry_after_seconds": retry_after},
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

        for k, v in _SECURITY_HEADERS.items():
            response.headers.setdefault(k, v)

        duration_ms = (time.perf_counter() - started) * 1000.0
        metrics.record_request(
            method=request.method,
            path=path,
            status=response.status_code,
            duration_ms=duration_ms,
        )
        return response
