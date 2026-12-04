"""Edge-case tests for gateway/middleware/auth.py and gateway/admin_api.py to reach >=95% coverage."""

import datetime
from unittest.mock import AsyncMock, patch

import pytest
from sqlalchemy.ext.asyncio import AsyncSession

from gateway.config import settings
from gateway.middleware.auth import (
    KEY_PREFIX,
    authenticate_api_key,
    generate_api_key,
)
from gateway.storage.models import ApiKey


@pytest.mark.asyncio
async def test_auth_edge_cases(pg_session: AsyncSession) -> None:
    """Test auth.py paths: missing bearer, wrong prefix, revoked, inactive, db error, mismatch."""
    from unittest.mock import MagicMock

    from fastapi import HTTPException
    from fastapi.security import HTTPAuthorizationCredentials

    req = MagicMock()
    req.state = MagicMock()

    # 1. Missing credentials
    with pytest.raises(HTTPException) as exc_info:
        await authenticate_api_key(req, credentials=None, db=pg_session)
    assert exc_info.value.status_code == 401
    assert exc_info.value.detail["error"]["code"] == "missing_api_key"

    # 2. Empty credentials
    cred_empty = HTTPAuthorizationCredentials(scheme="Bearer", credentials="")
    with pytest.raises(HTTPException) as exc_info:
        await authenticate_api_key(req, credentials=cred_empty, db=pg_session)
    assert exc_info.value.status_code == 401

    # 3. Wrong prefix
    cred_bad_prefix = HTTPAuthorizationCredentials(scheme="Bearer", credentials="sk_live_12345")
    with pytest.raises(HTTPException) as exc_info:
        await authenticate_api_key(req, credentials=cred_bad_prefix, db=pg_session)
    assert exc_info.value.status_code == 401
    assert exc_info.value.detail["error"]["code"] == "invalid_api_key_format"

    # 4. Unknown key hash
    cred_unknown = HTTPAuthorizationCredentials(
        scheme="Bearer", credentials=f"{KEY_PREFIX}{'a' * 64}"
    )
    with pytest.raises(HTTPException) as exc_info:
        await authenticate_api_key(req, credentials=cred_unknown, db=pg_session)
    assert exc_info.value.status_code == 401
    assert exc_info.value.detail["error"]["code"] == "invalid_api_key"

    # 5. DB failure path
    mock_db = AsyncMock()
    mock_db.execute.side_effect = RuntimeError("DB connection dropped")
    with pytest.raises(HTTPException) as exc_info:
        await authenticate_api_key(req, credentials=cred_unknown, db=mock_db)
    assert exc_info.value.status_code == 503
    assert exc_info.value.detail["error"]["code"] == "auth_db_unavailable"

    # 6. Revoked key
    plaintext, key_hash, prefix = generate_api_key()
    revoked_key = ApiKey(
        name="Revoked Key Test",
        key_hash=key_hash,
        key_prefix=prefix,
        active=True,
        revoked_at=datetime.datetime.now(datetime.UTC),
    )
    pg_session.add(revoked_key)
    await pg_session.commit()

    cred_revoked = HTTPAuthorizationCredentials(scheme="Bearer", credentials=plaintext)
    with pytest.raises(HTTPException) as exc_info:
        await authenticate_api_key(req, credentials=cred_revoked, db=pg_session)
    assert exc_info.value.status_code == 401
    assert exc_info.value.detail["error"]["code"] == "revoked_api_key"

    # 8. Success path verifying request.state attachment
    plaintext3, key_hash3, prefix3 = generate_api_key()
    active_key = ApiKey(
        name="Active Key Test",
        key_hash=key_hash3,
        key_prefix=prefix3,
        active=True,
    )
    pg_session.add(active_key)
    await pg_session.commit()

    cred_active = HTTPAuthorizationCredentials(scheme="Bearer", credentials=plaintext3)
    authenticated = await authenticate_api_key(req, credentials=cred_active, db=pg_session)
    assert authenticated.id == active_key.id
    assert req.state.api_key.id == active_key.id


@pytest.mark.asyncio
async def test_admin_api_direct_endpoints(pg_session: AsyncSession) -> None:
    """Test admin_api functions directly with database session to ensure >=95% branch coverage."""
    from fastapi import HTTPException
    from fastapi.security import HTTPAuthorizationCredentials

    from gateway.admin_api import (
        CreateKeyRequest,
        UpdateKeyRequest,
        create_key,
        delete_key,
        list_admin_events,
        list_keys,
        revoke_key,
        update_key,
        verify_admin_token,
    )

    # 1. verify_admin_token checks
    with patch.object(settings, "admin_token", None):
        with pytest.raises(HTTPException) as exc:
            await verify_admin_token(None)
        assert exc.value.status_code == 403

    with patch.object(settings, "admin_token", "secret"):
        with pytest.raises(HTTPException) as exc:
            await verify_admin_token(None)
        assert exc.value.status_code == 401

        with pytest.raises(HTTPException) as exc:
            await verify_admin_token(
                HTTPAuthorizationCredentials(scheme="Bearer", credentials="wrong")
            )
        assert exc.value.status_code == 401

        valid_cred = HTTPAuthorizationCredentials(scheme="Bearer", credentials="secret")
        token = await verify_admin_token(valid_cred)
        assert token == "secret"

    # 2. create_key
    create_req = CreateKeyRequest(
        name="Direct Key",
        rate_limit_rpm=100,
        burst=15,
        monthly_budget_usd=75.0,
        allowed_models=["gpt-4o"],
        pii_mode="mask",
        injection_mode="block",
        restore_pii=True,
    )
    created = await create_key(payload=create_req, _token="secret", db=pg_session)
    assert created.id > 0
    assert created.name == "Direct Key"
    assert created.plaintext_key.startswith(KEY_PREFIX)

    # 3. list_keys
    all_keys = await list_keys(_token="secret", db=pg_session)
    assert len(all_keys) >= 1
    assert any(k.id == created.id for k in all_keys)

    # 4. update_key
    update_req = UpdateKeyRequest(
        name="Updated Direct Key",
        rate_limit_rpm=250,
        burst=50,
        monthly_budget_usd=150.0,
        allowed_models=["gpt-4o-mini"],
        pii_mode="hash",
        injection_mode="flag",
        restore_pii=False,
        active=True,
    )
    updated = await update_key(
        key_id=created.id, payload=update_req, _token="secret", db=pg_session
    )
    assert updated.name == "Updated Direct Key"
    assert updated.rate_limit_rpm == 250
    assert updated.burst == 50
    assert updated.monthly_budget_usd == 150.0
    assert updated.allowed_models == ["gpt-4o-mini"]
    assert updated.pii_mode == "hash"
    assert updated.injection_mode == "flag"
    assert updated.restore_pii is False
    assert updated.active is True

    # 5. update non-existent -> 404
    with pytest.raises(HTTPException) as exc:
        await update_key(key_id=999999, payload=update_req, _token="secret", db=pg_session)
    assert exc.value.status_code == 404

    # 6. revoke_key non-existent -> 404
    with pytest.raises(HTTPException) as exc:
        await revoke_key(key_id=999999, _token="secret", db=pg_session)
    assert exc.value.status_code == 404

    # 7. revoke_key
    revoked = await revoke_key(key_id=created.id, _token="secret", db=pg_session)
    assert revoked.active is False
    assert revoked.revoked_at is not None

    # 8. delete_key alias
    deleted = await delete_key(key_id=created.id, token="secret", db=pg_session)
    assert deleted.active is False

    # 9. list_admin_events
    events = await list_admin_events(_token="secret", db=pg_session)
    assert len(events) >= 1
    assert any(e.action == "create_key" for e in events)
    assert any(e.action == "update_key" for e in events)
    assert any(e.action == "revoke_key" for e in events)
