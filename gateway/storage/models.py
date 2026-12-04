"""SQLAlchemy 2 async ORM declarative models."""

import datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    """Base declarative model."""

    pass


class ApiKey(Base):
    """API key entity for client authentication and rate-limiting."""

    __tablename__ = "api_keys"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    key_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    key_prefix: Mapped[str] = mapped_column(String(16), nullable=False)
    rate_limit_rpm: Mapped[int] = mapped_column(Integer, default=60, nullable=False)
    burst: Mapped[int] = mapped_column(Integer, default=10, nullable=False)
    monthly_budget_usd: Mapped[float] = mapped_column(Float, default=100.0, nullable=False)
    allowed_models: Mapped[list[str]] = mapped_column(JSON, default=lambda: ["*"], nullable=False)
    pii_mode: Mapped[str] = mapped_column(String(20), default="mask", nullable=False)
    pii_type_config: Mapped[dict[str, str]] = mapped_column(JSON, default=dict, nullable=False)
    injection_mode: Mapped[str] = mapped_column(String(20), default="block", nullable=False)
    restore_pii: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_at: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.datetime.now(datetime.UTC),
        nullable=False,
    )
    revoked_at: Mapped[datetime.datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )

    requests: Mapped[list["RequestAudit"]] = relationship("RequestAudit", back_populates="api_key")


class RequestAudit(Base):
    """Audit log for processed gateway requests. No raw prompt stored by default."""

    __tablename__ = "requests"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    request_id: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    key_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("api_keys.id"), nullable=True)
    ts: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.datetime.now(datetime.UTC),
        index=True,
        nullable=False,
    )
    model: Mapped[str] = mapped_column(String(100), nullable=False)
    provider: Mapped[str] = mapped_column(String(50), nullable=False)
    status_code: Mapped[int] = mapped_column(Integer, nullable=False)
    decisions: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    injection_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    pii_counts: Mapped[dict[str, int]] = mapped_column(JSON, default=dict, nullable=False)
    cache_status: Mapped[str] = mapped_column(String(20), default="miss", nullable=False)
    prompt_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    completion_tokens: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    cost_usd: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    overhead_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    error_code: Mapped[str | None] = mapped_column(String(50), nullable=True)

    api_key: Mapped[ApiKey | None] = relationship("ApiKey", back_populates="requests")

    __table_args__ = (Index("ix_requests_key_id_ts", "key_id", "ts"),)


class RequestPayload(Base):
    """Optional payload storage strictly when explicit prompt logging is enabled."""

    __tablename__ = "request_payloads"

    request_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    redacted_prompt: Mapped[str | None] = mapped_column(Text, nullable=True)
    redacted_response: Mapped[str | None] = mapped_column(Text, nullable=True)
    expires_at: Mapped[datetime.datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class SpendMonthly(Base):
    """Monthly spend record for persistent billing reconciliation."""

    __tablename__ = "spend_monthly"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    key_id: Mapped[int] = mapped_column(Integer, ForeignKey("api_keys.id"), nullable=False)
    month: Mapped[str] = mapped_column(String(7), nullable=False)  # Format: YYYY-MM
    spend_usd: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)

    __table_args__ = (Index("ix_spend_monthly_key_month", "key_id", "month", unique=True),)


class AdminEvent(Base):
    """Tamper-evident log for admin actions (key creation, revocation, policy edit)."""

    __tablename__ = "admin_events"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[datetime.datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.datetime.now(datetime.UTC),
        nullable=False,
    )
    action: Mapped[str] = mapped_column(String(50), nullable=False)
    target: Mapped[str] = mapped_column(String(100), nullable=False)
    actor: Mapped[str] = mapped_column(String(100), nullable=False)
