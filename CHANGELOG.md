# Changelog

All notable changes to GuardRail Gateway are documented in this file.

## [0.2.0] - 2026-12-10

### Added
- Dependabot configuration (`.github/dependabot.yml`) covering pip, npm (`/dashboard`), Dockerfiles, and GitHub Actions.
- FastAPI root index endpoint (`GET /`) providing API endpoint discovery and dashboard URL guidance.
- Cross-platform one-command local dev launchers (`scripts/dev.ps1` and `scripts/dev.sh`) with automatic ephemeral dev session `ADMIN_TOKEN` / `CACHE_HMAC_SECRET` and SQLite/fail-open fallback diagnostics when Docker/Redis are unavailable locally.
- Production HTTPS reverse-proxy overlay (`docker-compose.prod.yml`, `deploy/Caddyfile`) and deployment operations guide (`docs/DEPLOYMENT.md`).
- Open-source community and governance scaffolding: `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, issue templates, pull request template, `docs/assets/` dashboard screenshots, workflow `demo.gif`, and `docs/RELEASE_NOTES_DRAFT.md`.

### Fixed
- **Gateway Circuit-Breaker Loop Refresh:** Refreshed stale `RedisCircuitBreaker` bindings in `gateway/main.py` when the active Redis connection changes across async loops or reconnects, preventing `Event loop is closed` (`HTTP 502`) errors in multi-test / multi-loop Redis runs.
- **CI Real-Redis Suite:** Fixed `TokenBucketRateLimiter.check_rate_limit(key_id=..., rate_limit_rpm=..., burst=...)` keyword argument mismatch and exercised actual `/admin/*` and `/v1/*` HTTP endpoints across independent worker `AuthKeyCache` instances in `tests/integration/test_auth_cache_multiprocess.py`.
- **Docker Compose Redis Service:** Added minimal entrypoint capabilities (`CHOWN`, `SETUID`, `SETGID`, `DAC_OVERRIDE`) alongside `cap_drop: ALL` so `redis:7-alpine` drops root to UID `redis` and passes health checks reliably.
- **Upstream Circuit-Breaker Resilience:** Guarded `RedisCircuitBreaker` calls in `ResilientRouter` against `OSError`/`RedisError` and gated startup Redis initialization on `check_redis_health()` so intentional `REDIS_FAIL_CLOSED=false` local dev mode routes cleanly instead of returning `502 Bad Gateway` (leaving auth, revocation, rate-limit, and budget admission gates strictly fail-closed under `REDIS_FAIL_CLOSED=true`).
- **Formatted International Phone Detection:** Updated `E164_PHONE_REGEX` and digit-count bounds (`7..15`) in `gateway/detectors/pii_rules.py` so formatted numbers such as `+1-555-019-2834` are detected without loosening negative boundaries.
- **Dry-Run & Injection Finding Deduplication:** Deduplicated `l1_matches` by `rule_id` in `InjectionDefenseEngine` and `dry_run_pipeline` so Playground and response diagnostics emit each triggered rule once.
- **Dashboard UX & Accessibility:** Filtered revoked keys out of Overview's active budget list (showing a hidden count note), prioritized active keys and marked `[Revoked]` keys in Policy, associated `<label htmlFor>` attributes in Playground, prevented header wrapping at intermediate widths, added accessible label to keyboard shortcuts button, and moved Live Traffic empty-state outside horizontal table overflow.

### Security (P0–P2 Hardening Summary)
- **Security (P0–P2 & Final Remediation):** Complete P0 Security Sprint, P1 Comprehensive Hardening Sprint, P2 CI/Bandit/Header Allowlist Sprint, and Consolidated P0/P1 Security Remediation (`ports: !reset []` on `docker-compose.prod.yml`, mandatory 64-hex SHA-256 classifier checksum enforcement, dedicated `CACHE_HMAC_SECRET`, exception traceback redaction in `JSONFormatter`, streaming `CancelledError`/per-chunk timeout handling, atomic `RedisCircuitBreaker.record_failure()` Lua script, horizontal-whitespace PII regex separators, and synchronous `RequestAudit` accuracy).
