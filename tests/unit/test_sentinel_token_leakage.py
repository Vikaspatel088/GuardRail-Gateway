"""Sentinel test checking that secret tokens (gr_live_...) are never exposed in logs or responses."""

import logging
from unittest.mock import patch

import pytest
from httpx import ASGITransport, AsyncClient

from gateway.main import app


@pytest.mark.asyncio
async def test_sentinel_token_never_in_logs_or_responses(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Send requests with an API key and verify gr_live_* never appears in application logs."""
    test_key = "gr_live_sentinel999888777666555444333222111"
    caplog.set_level(logging.DEBUG)

    with patch("gateway.middleware.auth.authenticate_api_key") as mock_auth:
        from gateway.storage.models import ApiKey

        dummy_key = ApiKey(
            id=99,
            name="sentinel-key",
            key_hash="dummy_hash",
            key_prefix="gr_live_sent",
            active=True,
            rate_limit_rpm=60,
            burst=10,
            monthly_budget_usd=100.0,
        )
        mock_auth.return_value = dummy_key

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            resp = await client.post(
                "/v1/chat/completions",
                headers={"Authorization": f"Bearer {test_key}"},
                json={
                    "model": "gpt-4o",
                    "messages": [{"role": "user", "content": "Hello sentinel"}],
                },
            )
            # Response body must never contain the token
            assert test_key not in resp.text

    # Search all captured log records
    for record in caplog.records:
        assert test_key not in record.message
        if hasattr(record, "args") and record.args:
            for arg in record.args:
                assert test_key not in str(arg)
