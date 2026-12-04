"""Configuration management for GuardRail Gateway."""

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings validated via environment variables."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    # Gateway Server Environment
    gateway_env: str = Field(
        default="development", description="Environment: development, test, production"
    )
    gateway_host: str = Field(default="0.0.0.0", description="Bind host")
    gateway_port: int = Field(default=8080, description="Bind port")
    log_level: str = Field(default="INFO", description="Logging level")
    debug: bool = Field(default=False, description="Debug mode")

    # Admin Security
    admin_token: str | None = Field(
        default=None, description="Admin secret token; required for /admin routes"
    )
    allowed_origins: list[str] = Field(
        default=["http://localhost:5173", "http://localhost:3000", "http://127.0.0.1:5173"],
        description="Allowed CORS origins",
    )

    # Database
    database_url: str = Field(
        default="postgresql+asyncpg://postgres:postgres@localhost:5432/guardrail_gateway",
        description="Async database connection string",
    )
    db_pool_size: int = Field(default=10, description="SQLAlchemy connection pool size")
    db_max_overflow: int = Field(default=20, description="SQLAlchemy max pool overflow")

    # Redis
    redis_url: str = Field(default="redis://localhost:6379/0", description="Redis connection URL")
    redis_fail_closed: bool = Field(
        default=True, description="Fail closed (HTTP 503) if Redis is unavailable"
    )

    # Request Limits & Timeouts
    max_request_body_bytes: int = Field(
        default=10_485_760, description="Max body size in bytes (10MB)"
    )
    max_messages_count: int = Field(
        default=200, description="Max messages in chat completion request"
    )
    max_requested_tokens: int = Field(default=16_384, description="Max tokens allowed per request")
    request_timeout_seconds: float = Field(
        default=30.0, description="Total gateway request timeout"
    )
    upstream_timeout_seconds: float = Field(default=25.0, description="Upstream provider timeout")

    # Mock Provider
    mock_provider_enabled: bool = Field(default=True, description="Enable local mock provider")
    mock_default_latency_ms: int = Field(
        default=20, description="Simulated response latency in milliseconds"
    )
    mock_simulated_failure_rate: float = Field(
        default=0.0, description="Simulated failure probability 0.0-1.0"
    )

    # Caching (Disabled by default until Day 3 PII redaction pipeline is active)
    cache_enabled: bool = Field(
        default=True, description="Enable request caching (requires post-redacted text)"
    )
    cache_ttl_seconds: int = Field(default=3600, description="Exact-match cache TTL in seconds")

    # Injection Classifier Layer (Day 4: TF-IDF + Logistic Regression)
    classifier_enabled: bool = Field(
        default=True, description="Enable TF-IDF Logistic Regression injection classifier"
    )
    classifier_weights_path: str = Field(
        default="gateway/detectors/artifacts/classifier_weights.json",
        description="Path to serialized classifier weights JSON",
    )
    classifier_weights_sha256: str = Field(
        default="40bac8124dabf9fc304f31d0d0f99209f67eb6390e3d92f2405059a62c004901",
        description="Expected SHA-256 integrity hash for classifier weights",
    )
    classifier_threshold: float = Field(
        default=0.60,
        description="Default decision threshold for injection classification",
    )

    # Routing & Circuit Breaker
    router_max_retries: int = Field(default=2, description="Max retries for primary provider")
    circuit_breaker_failure_threshold: int = Field(
        default=3, description="Consecutive failures to trip circuit"
    )
    circuit_breaker_cooldown_seconds: float = Field(
        default=5.0, description="Seconds before half-open probe"
    )

    # Observability & Metrics
    metrics_auth_required: bool = Field(
        default=True, description="Require admin token for /metrics exposition"
    )
    upstream_openai_api_base: str = Field(
        default="https://api.openai.com/v1", description="Upstream OpenAI API base"
    )
    upstream_openai_api_key: str | None = Field(default=None, description="Upstream OpenAI API key")

    # Privacy & Auditing
    enable_prompt_logging: bool = Field(
        default=False, description="Persist prompt text in audit payload storage"
    )
    prompt_logging_ttl_days: int = Field(
        default=7, description="Retention TTL for audited payloads"
    )


settings = Settings()
