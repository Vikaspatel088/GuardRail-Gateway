"""Request limits, streaming body size validation, timeout enforcement, and header security middleware."""

import asyncio
import contextlib
import contextvars
import uuid

from fastapi.responses import JSONResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from gateway.config import settings

# Safe headers allowed to be forwarded upstream or exposed downstream
ALLOWED_FORWARD_HEADERS: set[str] = {
    "accept",
    "accept-encoding",
    "content-type",
    "traceparent",
    "tracestate",
    "user-agent",
    "x-request-id",
}

incoming_headers_ctx: contextvars.ContextVar[dict[str, str] | None] = contextvars.ContextVar(
    "incoming_headers_ctx", default=None
)


class _PayloadTooLargeError(Exception):
    """Raised internally when a streamed/chunked request body exceeds max_request_body_bytes."""

    def __init__(self, bytes_received: int) -> None:
        super().__init__("Request body too large")
        self.bytes_received = bytes_received


class RequestSecurityMiddleware:
    """Pure ASGI middleware enforcing request limits, total request timeout, and security headers.

    - Generates or propagates X-Request-ID.
    - Rejects oversized Content-Length AND oversized chunked/unbounded Transfer-Encoding bodies (413).
    - Enforces total request timeout for non-SSE-feed endpoints (504).
    - Attaches mandatory security headers to every downstream response.
    """

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers_list: list[tuple[bytes, bytes]] = list(scope.get("headers") or [])
        header_map: dict[str, str] = {}
        for k, v in headers_list:
            header_map[k.decode("latin-1").lower()] = v.decode("latin-1")

        # 1. Request ID Generation or Propagation & Safe Upstream Trace Context
        request_id = header_map.get("x-request-id") or f"req_{uuid.uuid4().hex}"
        header_map["x-request-id"] = request_id
        state = scope.setdefault("state", {})
        state["request_id"] = request_id
        headers_ctx_token = incoming_headers_ctx.set(header_map)

        try:
            await self._handle_http(scope, receive, send, header_map, request_id)
        finally:
            incoming_headers_ctx.reset(headers_ctx_token)

    async def _handle_http(
        self,
        scope: Scope,
        receive: Receive,
        send: Send,
        header_map: dict[str, str],
        request_id: str,
    ) -> None:

        # 2. Fast Content-Length check
        content_length = header_map.get("content-length")
        if content_length:
            try:
                body_len = int(content_length)
                if body_len < 0:
                    raise ValueError("Negative Content-Length")
                if body_len > settings.max_request_body_bytes:
                    resp = JSONResponse(
                        status_code=413,
                        content={
                            "error": {
                                "message": (
                                    f"Request body too large ({body_len} bytes). "
                                    f"Maximum allowed is {settings.max_request_body_bytes} bytes."
                                ),
                                "type": "invalid_request_error",
                                "param": None,
                                "code": "request_too_large",
                            }
                        },
                        headers={"X-Request-ID": request_id},
                    )
                    await self._send_with_security_headers(resp, scope, receive, send, request_id)
                    return
            except ValueError:
                resp = JSONResponse(
                    status_code=400,
                    content={
                        "error": {
                            "message": "Invalid Content-Length header.",
                            "type": "invalid_request_error",
                            "param": None,
                            "code": "invalid_header",
                        }
                    },
                    headers={"X-Request-ID": request_id},
                )
                await self._send_with_security_headers(resp, scope, receive, send, request_id)
                return

        # 3. Streaming / chunked body byte counter in receive()
        bytes_received = 0
        too_large_bytes: int | None = None
        response_started = False
        first_byte_event = asyncio.Event()

        async def guarded_receive() -> Message:
            nonlocal bytes_received, too_large_bytes
            message = await receive()
            if message["type"] == "http.request":
                chunk = message.get("body", b"")
                bytes_received += len(chunk)
                if bytes_received > settings.max_request_body_bytes:
                    too_large_bytes = bytes_received
                    raise _PayloadTooLargeError(bytes_received)
            return message

        async def guarded_send(message: Message) -> None:
            nonlocal response_started
            if too_large_bytes is not None and not response_started:
                # Suppress any downstream 400/500 triggered by _PayloadTooLargeError during body parsing
                return
            if message["type"] == "http.response.start":
                response_started = True
                first_byte_event.set()
                raw_headers = list(message.get("headers") or [])
                existing_keys = {k.lower() for k, _ in raw_headers}
                sec_headers: list[tuple[bytes, bytes]] = [
                    (b"x-request-id", request_id.encode("latin-1")),
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"x-xss-protection", b"1; mode=block"),
                    (b"strict-transport-security", b"max-age=31536000; includeSubDomains"),
                ]
                for hk, hv in sec_headers:
                    if hk not in existing_keys:
                        raw_headers.append((hk, hv))
                message = {**message, "headers": raw_headers}
            await send(message)

        path = scope.get("path", "")
        apply_timeout = path != "/admin/feed" and settings.request_timeout_seconds > 0

        try:
            if apply_timeout:

                async def _invoke_app() -> None:
                    await self.app(scope, guarded_receive, guarded_send)

                app_task: asyncio.Task[None] = asyncio.create_task(_invoke_app())
                first_byte_task: asyncio.Task[bool] = asyncio.create_task(first_byte_event.wait())
                try:
                    done, _ = await asyncio.wait(
                        {app_task, first_byte_task},
                        timeout=settings.request_timeout_seconds,
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    if not done:
                        first_byte_task.cancel()
                        app_task.cancel()
                        with contextlib.suppress(BaseException):
                            await app_task
                        with contextlib.suppress(BaseException):
                            await first_byte_task
                        if not response_started:
                            resp = JSONResponse(
                                status_code=504,
                                content={
                                    "error": {
                                        "message": "Gateway request timed out.",
                                        "type": "api_error",
                                        "param": None,
                                        "code": "request_timeout",
                                    }
                                },
                            )
                            await self._send_with_security_headers(
                                resp, scope, receive, send, request_id
                            )
                        return

                    first_byte_task.cancel()
                    with contextlib.suppress(BaseException):
                        await first_byte_task
                    await app_task
                except asyncio.CancelledError:
                    first_byte_task.cancel()
                    app_task.cancel()
                    with contextlib.suppress(BaseException):
                        await app_task
                    with contextlib.suppress(BaseException):
                        await first_byte_task
                    raise
            else:
                await self.app(scope, guarded_receive, guarded_send)
        except _PayloadTooLargeError as size_exc:
            too_large_bytes = size_exc.bytes_received

        if too_large_bytes is not None and not response_started:
            resp = JSONResponse(
                status_code=413,
                content={
                    "error": {
                        "message": (
                            f"Request body too large ({too_large_bytes} bytes). "
                            f"Maximum allowed is {settings.max_request_body_bytes} bytes."
                        ),
                        "type": "invalid_request_error",
                        "param": None,
                        "code": "request_too_large",
                    }
                },
            )
            await self._send_with_security_headers(resp, scope, receive, send, request_id)

    async def _send_with_security_headers(
        self,
        resp: JSONResponse,
        scope: Scope,
        receive: Receive,
        send: Send,
        request_id: str,
    ) -> None:
        resp.headers["X-Request-ID"] = request_id
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-XSS-Protection"] = "1; mode=block"
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        await resp(scope, receive, send)


def filter_upstream_headers(incoming_headers: dict[str, str]) -> dict[str, str]:
    """Filter headers to only forward allow-listed headers upstream."""
    return {
        k.lower(): v for k, v in incoming_headers.items() if k.lower() in ALLOWED_FORWARD_HEADERS
    }
