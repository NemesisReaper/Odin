"""Stable error envelope: {"error": {"code", "message", "trace_id"}}.

Clients (the Forge UI) switch on `code`, never on `message`.
"""

from enum import StrEnum

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

from services.api.log import get_trace_id, logger


class ErrorCode(StrEnum):
    # Codes required by the spec.
    UNAUTHENTICATED = "unauthenticated"
    PERMISSION_DENIED = "permission_denied"
    LEASE_CONFLICT = "lease_conflict"
    STALE_FENCING_TOKEN = "stale_fencing_token"  # noqa: S105 - error code, not a secret
    INVALID_SCOPE = "invalid_scope"
    SOURCE_UNAVAILABLE = "source_unavailable"
    IDEMPOTENCY_CONFLICT = "idempotency_conflict"
    VALIDATION_ERROR = "validation_error"
    APPROVAL_REQUIRED = "approval_required"
    BUDGET_EXCEEDED = "budget_exceeded"
    CONTRACT_EXPIRED = "contract_expired"
    RETRYABLE_CONFLICT = "retryable_conflict"
    RATE_LIMITED = "rate_limited"
    PAYLOAD_TOO_LARGE = "payload_too_large"
    REQUEST_TIMEOUT = "request_timeout"
    # Generic codes so that every error response uses the same envelope.
    INVALID_REQUEST = "invalid_request"
    NOT_FOUND = "not_found"
    INTERNAL = "internal"


STATUS_BY_CODE: dict[ErrorCode, int] = {
    ErrorCode.UNAUTHENTICATED: 401,
    ErrorCode.PERMISSION_DENIED: 403,
    ErrorCode.LEASE_CONFLICT: 409,
    ErrorCode.STALE_FENCING_TOKEN: 409,
    ErrorCode.INVALID_SCOPE: 403,
    ErrorCode.SOURCE_UNAVAILABLE: 503,
    ErrorCode.IDEMPOTENCY_CONFLICT: 409,
    ErrorCode.VALIDATION_ERROR: 422,
    ErrorCode.APPROVAL_REQUIRED: 403,
    ErrorCode.BUDGET_EXCEEDED: 429,
    ErrorCode.CONTRACT_EXPIRED: 403,
    ErrorCode.RETRYABLE_CONFLICT: 503,
    ErrorCode.RATE_LIMITED: 429,
    ErrorCode.PAYLOAD_TOO_LARGE: 413,
    ErrorCode.REQUEST_TIMEOUT: 504,
    ErrorCode.INVALID_REQUEST: 422,
    ErrorCode.NOT_FOUND: 404,
    ErrorCode.INTERNAL: 500,
}


class ApiError(Exception):
    def __init__(
        self,
        code: ErrorCode,
        message: str,
        *,
        details: dict | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details
        self.status_code = STATUS_BY_CODE[code]


def error_response(
    code: ErrorCode,
    message: str,
    *,
    details: dict | None = None,
    extra_headers: dict[str, str] | None = None,
) -> JSONResponse:
    headers: dict[str, str] = {}
    if code is ErrorCode.UNAUTHENTICATED:
        headers["WWW-Authenticate"] = "Bearer"
    if extra_headers:
        headers.update(extra_headers)
    err_body: dict = {"code": code.value, "message": message, "trace_id": get_trace_id()}
    if details is not None:
        err_body["details"] = details
    return JSONResponse(
        status_code=STATUS_BY_CODE[code],
        content={"error": err_body},
        headers=headers or None,
    )


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(ApiError)
    async def _api_error(_: Request, exc: ApiError) -> JSONResponse:
        extra: dict[str, str] | None = None
        if exc.code is ErrorCode.RATE_LIMITED and exc.details:
            retry_after = exc.details.get("retry_after_seconds")
            if retry_after is not None:
                extra = {"Retry-After": str(retry_after)}
        return error_response(exc.code, exc.message, details=exc.details, extra_headers=extra)

    @app.exception_handler(RequestValidationError)
    async def _validation(_: Request, exc: RequestValidationError) -> JSONResponse:
        return error_response(ErrorCode.VALIDATION_ERROR, "Request validation failed")

    @app.exception_handler(StarletteHTTPException)
    async def _http(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        if exc.status_code == 404:
            return error_response(ErrorCode.NOT_FOUND, "Not found")
        if exc.status_code in (401, 403):
            code = (
                ErrorCode.UNAUTHENTICATED if exc.status_code == 401 else ErrorCode.PERMISSION_DENIED
            )
            return error_response(code, str(exc.detail))
        return error_response(ErrorCode.INVALID_REQUEST, str(exc.detail))

    @app.exception_handler(Exception)
    async def _unhandled(_: Request, exc: Exception) -> JSONResponse:
        logger.exception("unhandled error")
        return error_response(ErrorCode.INTERNAL, "Internal error")
