"""Initial schema for api_keys, requests, admin_events, request_payloads, spend_monthly.

Revision ID: 001_initial_schema
Revises: None
Create Date: 2026-11-17 22:45:00.000000

"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "001_initial_schema"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # 1. api_keys table
    op.create_table(
        "api_keys",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("name", sa.String(length=100), nullable=False),
        sa.Column("key_hash", sa.String(length=64), nullable=False),
        sa.Column("key_prefix", sa.String(length=16), nullable=False),
        sa.Column("rate_limit_rpm", sa.Integer(), nullable=False, server_default="60"),
        sa.Column("burst", sa.Integer(), nullable=False, server_default="10"),
        sa.Column("monthly_budget_usd", sa.Float(), nullable=False, server_default="100.0"),
        sa.Column("allowed_models", sa.JSON(), nullable=False),
        sa.Column("pii_mode", sa.String(length=20), nullable=False, server_default="mask"),
        sa.Column("injection_mode", sa.String(length=20), nullable=False, server_default="block"),
        sa.Column("restore_pii", sa.Boolean(), nullable=False, server_default=sa.text("false")),
        sa.Column("active", sa.Boolean(), nullable=False, server_default=sa.text("true")),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_api_keys_key_hash", "api_keys", ["key_hash"], unique=True)

    # 2. requests (audit) table
    op.create_table(
        "requests",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("request_id", sa.String(length=64), nullable=False),
        sa.Column("key_id", sa.Integer(), nullable=True),
        sa.Column("ts", sa.DateTime(timezone=True), nullable=False),
        sa.Column("model", sa.String(length=100), nullable=False),
        sa.Column("provider", sa.String(length=50), nullable=False),
        sa.Column("status_code", sa.Integer(), nullable=False),
        sa.Column("decisions", sa.JSON(), nullable=False),
        sa.Column("injection_score", sa.Float(), nullable=True),
        sa.Column("pii_counts", sa.JSON(), nullable=False),
        sa.Column("cache_status", sa.String(length=20), nullable=False, server_default="miss"),
        sa.Column("prompt_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("completion_tokens", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("cost_usd", sa.Float(), nullable=False, server_default="0.0"),
        sa.Column("latency_ms", sa.Float(), nullable=False, server_default="0.0"),
        sa.Column("overhead_ms", sa.Float(), nullable=False, server_default="0.0"),
        sa.Column("error_code", sa.String(length=50), nullable=True),
        sa.ForeignKeyConstraint(["key_id"], ["api_keys.id"], ondelete="SET NULL"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_requests_request_id", "requests", ["request_id"], unique=True)
    op.create_index("ix_requests_ts", "requests", ["ts"])
    op.create_index("ix_requests_key_id_ts", "requests", ["key_id", "ts"])

    # 3. request_payloads table (optional prompt logging)
    op.create_table(
        "request_payloads",
        sa.Column("request_id", sa.String(length=64), nullable=False),
        sa.Column("redacted_prompt", sa.Text(), nullable=True),
        sa.Column("redacted_response", sa.Text(), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint("request_id"),
    )

    # 4. spend_monthly table
    op.create_table(
        "spend_monthly",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("key_id", sa.Integer(), nullable=False),
        sa.Column("month", sa.String(length=7), nullable=False),
        sa.Column("spend_usd", sa.Float(), nullable=False, server_default="0.0"),
        sa.ForeignKeyConstraint(["key_id"], ["api_keys.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index("ix_spend_monthly_key_month", "spend_monthly", ["key_id", "month"], unique=True)

    # 5. admin_events table
    op.create_table(
        "admin_events",
        sa.Column("id", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("ts", sa.DateTime(timezone=True), nullable=False),
        sa.Column("action", sa.String(length=50), nullable=False),
        sa.Column("target", sa.String(length=100), nullable=False),
        sa.Column("actor", sa.String(length=100), nullable=False),
        sa.PrimaryKeyConstraint("id"),
    )


def downgrade() -> None:
    op.drop_table("admin_events")
    op.drop_index("ix_spend_monthly_key_month", table_name="spend_monthly")
    op.drop_table("spend_monthly")
    op.drop_table("request_payloads")
    op.drop_index("ix_requests_key_id_ts", table_name="requests")
    op.drop_index("ix_requests_ts", table_name="requests")
    op.drop_index("ix_requests_request_id", table_name="requests")
    op.drop_table("requests")
    op.drop_index("ix_api_keys_key_hash", table_name="api_keys")
    op.drop_table("api_keys")
