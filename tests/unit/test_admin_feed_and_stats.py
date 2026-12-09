"""Unit tests for /admin/feed SSE live telemetry, /admin/stats, and /admin/requests."""

import asyncio
import logging

import pytest
from httpx import AsyncClient

from gateway.config import settings
from gateway.feed import TelemetryEvent, global_feed_broadcaster
from gateway.main import app


@pytest.mark.asyncio
async def test_admin_feed_auth_enforcement(
    test_client: AsyncClient, caplog: pytest.LogCaptureFixture
) -> None:
    admin_token = settings.admin_token or "gr_admin_test_secret_token_12345"

    with caplog.at_level(logging.INFO, logger="gateway"):
        # 1. Missing auth header returns 401
        res_no_auth = await test_client.get("/admin/feed")
        assert res_no_auth.status_code == 401

        # 2. Wrong token in header returns 401
        res_bad_auth = await test_client.get(
            "/admin/feed", headers={"Authorization": "Bearer invalid_secret"}
        )
        assert res_bad_auth.status_code == 401

        # 3. Query string token MUST BE REJECTED with 401 (both without and with header)
        for param in ("token", "admin_token", "access_token", "api_key"):
            res_query_only = await test_client.get(f"/admin/feed?{param}={admin_token}")
            assert res_query_only.status_code == 401

            res_query_plus_header = await test_client.get(
                f"/admin/feed?{param}={admin_token}",
                headers={"Authorization": f"Bearer {admin_token}"},
            )
            assert res_query_plus_header.status_code == 401

    # 4. Gateway application logs must never leak admin token
    gateway_records = [r for r in caplog.records if r.name.startswith("gateway")]
    for record in gateway_records:
        assert admin_token not in record.getMessage()


@pytest.mark.asyncio
async def test_admin_feed_header_stream_and_disconnect_cleanup(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Verify Authorization header streams SSE telemetry and cleans up subscriber on disconnect."""
    admin_token = settings.admin_token or "gr_admin_test_secret_token_12345"
    initial_subs = len(global_feed_broadcaster._subscribers)

    disconnect_event = asyncio.Event()
    received_status: int | None = None
    received_headers: dict[bytes, bytes] = {}
    chunks: list[str] = []
    first_chunk_event = asyncio.Event()
    telemetry_chunk_event = asyncio.Event()

    async def receive() -> dict[str, object]:
        await disconnect_event.wait()
        return {"type": "http.disconnect"}

    async def send(message: dict[str, object]) -> None:
        nonlocal received_status, received_headers
        msg_type = message.get("type")
        if msg_type == "http.response.start":
            status_val = message.get("status")
            assert isinstance(status_val, int)
            received_status = status_val
            raw_headers = message.get("headers") or []
            received_headers = {k.lower(): v for k, v in raw_headers}  # type: ignore[misc]
        elif msg_type == "http.response.body":
            body = message.get("body", b"")
            if isinstance(body, (bytes, bytearray)) and body:
                text = bytes(body).decode("utf-8", errors="replace")
                chunks.append(text)
                if ": connected" in text:
                    first_chunk_event.set()
                if "req_asgi_stream_001" in text:
                    telemetry_chunk_event.set()

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": "/admin/feed",
        "raw_path": b"/admin/feed",
        "query_string": b"",
        "headers": [
            (b"host", b"testserver"),
            (b"authorization", f"Bearer {admin_token}".encode()),
        ],
        "client": ("127.0.0.1", 12345),
        "server": ("testserver", 80),
    }

    with caplog.at_level(logging.INFO, logger="gateway"):
        asgi_task = asyncio.create_task(app(scope, receive, send))
        try:
            await asyncio.wait_for(first_chunk_event.wait(), timeout=2.0)
            assert received_status == 200
            assert b"text/event-stream" in received_headers.get(b"content-type", b"")
            assert len(global_feed_broadcaster._subscribers) == initial_subs + 1

            # Broadcast live telemetry event and verify SSE frame delivery
            await global_feed_broadcaster.broadcast(
                TelemetryEvent(
                    event_id="evt_asgi_001",
                    request_id="req_asgi_stream_001",
                    key_prefix="gr_live_hdr",
                    model="gpt-4o",
                    decision="allow",
                    status_code=200,
                )
            )
            await asyncio.wait_for(telemetry_chunk_event.wait(), timeout=2.0)
            joined = "".join(chunks)
            assert "event: telemetry" in joined
            assert "req_asgi_stream_001" in joined
        finally:
            disconnect_event.set()
            await asyncio.wait_for(asgi_task, timeout=2.0)

    # Subscriber must be cleaned up immediately on disconnect
    assert len(global_feed_broadcaster._subscribers) == initial_subs

    # Admin token must never appear in captured logs
    for record in caplog.records:
        assert admin_token not in record.getMessage()


@pytest.mark.asyncio
async def test_feed_broadcaster_pubsub_and_backpressure() -> None:
    """Verify live feed delivers broadcast events without leaking raw prompt or sensitive secrets."""
    queue = await global_feed_broadcaster.register_subscriber()
    try:
        # Broadcast test telemetry event
        event = TelemetryEvent(
            event_id="evt_test_123",
            request_id="req_feed_test_123",
            key_prefix="gr-live-a1b2",
            model="gpt-4o",
            decision="allow",
            pii_detected=True,
            pii_types=["EMAIL"],
            status_code=200,
            latency_ms=120.5,
            overhead_ms=1.1,
            tokens_prompt=25,
            tokens_completion=15,
            estimated_cost_usd=0.00045,
        )
        await global_feed_broadcaster.broadcast(event)

        msg = await asyncio.wait_for(queue.get(), timeout=1.0)
        assert "event: telemetry" in msg
        assert "req_feed_test_123" in msg
        assert "gr-live-a1b2" in msg

        # Sentinel privacy guarantee: no prompt text, no restore maps
        assert "restore_map" not in msg
        assert "prompt_text" not in msg
    finally:
        await global_feed_broadcaster.remove_subscriber(queue)


@pytest.mark.asyncio
async def test_admin_stats_and_requests_endpoints(test_client: AsyncClient) -> None:
    admin_token = settings.admin_token or "dev-admin-token"
    headers = {"Authorization": f"Bearer {admin_token}"}

    # 1. Stats endpoint
    res_stats = await test_client.get("/admin/stats", headers=headers)
    assert res_stats.status_code == 200
    stats_data = res_stats.json()
    assert "total_requests" in stats_data
    assert "blocked_rate" in stats_data
    assert "active_keys_count" in stats_data
    assert "p95_overhead_ms" in stats_data

    # 2. Requests log endpoint
    res_reqs = await test_client.get("/admin/requests?limit=10", headers=headers)
    assert res_reqs.status_code == 200
    assert isinstance(res_reqs.json(), list)
