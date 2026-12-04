"""Request limits, size validation, and header security middleware."""

import uuid
from collections.abc import Awaitable, Callable

from fastapi import Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from gateway.config import settings

# Safe headers allowed to be forwarded upstream or exposed downstream
ALLOWED_FORWARD_HEADERS: set[str] = {
    "accept",
    "accept-encoding",
    "content-type",
    "user-agent",
    "x-request-id",
}


class RequestSecurityMiddleware(BaseHTTPMiddleware):
    """Enforces request limits:

    - Generates and attaches request ID (X-Request-ID).
    - Checks Content-Length against MAX_REQUEST_BODY_BYTES.
    - Adds security headers to downstream responses.
    """

    async def dispatch(
        self, request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        # 1. Request ID Generation or Propagation
        request_id = request.headers.get("x-request-id")
        if not request_id:
            request_id = f"req_{uuid.uuid4().hex}"
        request.state.request_id = request_id

        # 2. Check Content-Length if present
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                body_len = int(content_length)
                if body_len > settings.max_request_body_bytes:
                    return JSONResponse(
                        status_code=413,
                        content={
                            "error": {
                                "message": f"Request body too large ({body_len} bytes). Maximum allowed is {settings.max_request_body_bytes} bytes.",
                                "type": "invalid_request_error",
                                "code": "request_too_large",
                            }
                        },
                        headers={"X-Request-ID": request_id},
                    )
            except ValueError:
                return JSONResponse(
                    status_code=400,
                    content={
                        "error": {
                            "message": "Invalid Content-Length header.",
                            "type": "invalid_request_error",
                            "code": "invalid_header",
                        }
                    },
                    headers={"X-Request-ID": request_id},
                )

        # 3. Process Request
        response = await call_next(request)

        # 4. Attach Security and Traceability Headers
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["X-XSS-Protection"] = "1; mode=block"
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return response


def filter_upstream_headers(incoming_headers: dict[str, str]) -> dict[str, str]:
    """Filter headers to only forward allow-listed headers upstream."""
    return {
        k.lower(): v for k, v in incoming_headers.items() if k.lower() in ALLOWED_FORWARD_HEADERS
    }
