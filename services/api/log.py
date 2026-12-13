"""JSON logging with per-request trace_id, request_id, and secret redaction.

The trace ID is taken from Forge's `x-b3-traceid` request header when present (so our logs
can be correlated with Forge's), otherwise generated. Every request also gets a fresh
`request_id`. Both are echoed in response headers and carried into audit_event rows.
All log messages and structured fields are passed through `odin_evidence.redaction` so
tokens, JWTs, OAuth headers, and key-like strings never reach stdout logs.
"""

import json
import logging
import re
import sys
import time
import uuid
from contextvars import ContextVar
from datetime import UTC, datetime

from odin_evidence.redaction import redact_dict, redact_string
from starlette.types import ASGIApp, Message, Receive, Scope, Send

logger = logging.getLogger("odin.api")

_trace_id: ContextVar[str | None] = ContextVar("trace_id", default=None)
_request_id: ContextVar[str | None] = ContextVar("request_id", default=None)
_log_ctx: ContextVar[dict | None] = ContextVar("log_ctx", default=None)
_B3_TRACE_ID = re.compile(r"^[0-9a-f]{16}([0-9a-f]{16})?$")


def get_trace_id() -> str | None:
    return _trace_id.get()


def get_request_id() -> str | None:
    return _request_id.get()


def bind_log_context(**fields: object) -> None:
    """Attach fields (e.g. tenant_id, installation_id) to the current request's access log line."""
    ctx = _log_ctx.get()
    if ctx is not None:
        ctx.update(fields)


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, object] = {
            "ts": datetime.fromtimestamp(record.created, UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "msg": redact_string(record.getMessage()),
        }
        trace_id = get_trace_id()
        if trace_id:
            payload["trace_id"] = trace_id
        request_id = get_request_id()
        if request_id:
            payload["request_id"] = request_id
        extra = getattr(record, "fields", None)
        if isinstance(extra, dict):
            payload.update(redact_dict(extra))
        if record.exc_info:
            payload["exc"] = redact_string(self.formatException(record.exc_info))
        return json.dumps(payload, default=str)


def configure_logging(level: str = "INFO") -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(level)
    for name in ("uvicorn", "uvicorn.error"):
        lg = logging.getLogger(name)
        lg.handlers = []
        lg.propagate = True
    logging.getLogger("uvicorn.access").disabled = True


class RequestContextMiddleware:
    """Pure ASGI middleware: sets trace_id + request_id and writes one JSON access log."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = {k.decode().lower(): v.decode() for k, v in scope.get("headers", [])}
        incoming = headers.get("x-b3-traceid", "").lower()
        trace_id = incoming if _B3_TRACE_ID.match(incoming) else uuid.uuid4().hex
        request_id = uuid.uuid4().hex

        t_token = _trace_id.set(trace_id)
        r_token = _request_id.set(request_id)
        c_token = _log_ctx.set({})
        status = 500
        start = time.perf_counter()

        async def send_wrapper(message: Message) -> None:
            nonlocal status
            if message["type"] == "http.response.start":
                status = message["status"]
                resp_headers = message.setdefault("headers", [])
                resp_headers.append((b"x-trace-id", trace_id.encode()))
                resp_headers.append((b"x-request-id", request_id.encode()))
            await send(message)

        try:
            await self.app(scope, receive, send_wrapper)
        finally:
            path = scope.get("path")
            if path != "/health":
                fields = {
                    "method": scope.get("method"),
                    "path": path,
                    "status": status,
                    "duration_ms": round((time.perf_counter() - start) * 1000, 2),
                    **(_log_ctx.get() or {}),
                }
                logger.info("request", extra={"fields": fields})
            _log_ctx.reset(c_token)
            _request_id.reset(r_token)
            _trace_id.reset(t_token)
