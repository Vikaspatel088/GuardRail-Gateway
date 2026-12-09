# GuardRail Gateway v0.2.0 — Release Notes

GuardRail Gateway `v0.2.0` delivers the complete P0–P2 security remediation, OpenAI streaming correctness hardening, real-time Graphite + Sage operations dashboard, Postman/Newman verification suite, and production TLS Docker deployment configuration.

GuardRail Gateway is a self-hosted, OpenAI-compatible security reverse proxy and governance console for LLM traffic. It enforces request-size/timeout limits, hashed API key authentication, Redis atomic token-bucket rate limiting and monthly USD budgets, deterministic PII redaction (with optional per-request streaming restoration), layered prompt-injection detection, and tenant-isolated post-redaction caching.

### Key Improvements in This Hardening Cycle

1. **Security & Data Integrity (P0)**
   - Fixed uppercase AWS `AKIA` secret detection after Unicode normalization, tightened Indian mobile and international E.164 phone regex boundaries (including formatted international numbers such as `+1-555-019-2834`), and blocked raw PII from reaching providers or Redis cache when any per-type rule specifies `block`.
   - Preserved `flag` injection decisions between `0.60` and `0.85`, ensured early rejected requests are audited with single-pass budget reconciliation, enforced Redis fail-closed auth/rate-limiting on `/v1/*` and `/v1/models`, and added cross-worker key version/revocation invalidation.
2. **Streaming, Contracts & Concurrency Hardening (P1)**
   - Independent per-choice (`n > 1`) and per-`tool_calls[].function.arguments` streaming PII restoration buffers preserving OpenAI SSE framing and `include_usage` semantics without cross-request leakage or partial-stream cache pollution.
   - Enforced chunked transfer `413` body limits, `504` per-chunk upstream & pre-header timeouts, streaming `CancelledError` cleanup, fail-closed 64-hex SHA-256 verification on L2 classifier weights, dedicated `CACHE_HMAC_SECRET`, log message/args/traceback scrubbing, atomic circuit-breaker failure Lua transitions, synchronous `RequestAudit` persistence (`AsyncAuditQueue` initialized on standby), and graceful upstream circuit-breaker error handling on Redis errors (while preserving strict HTTP `503` fail-closed admission gates under `REDIS_FAIL_CLOSED=true`).
   - Aligned Live Traffic SSE contracts, CORS `PATCH`/`DELETE` headers, Overview active key visibility, Policy key prioritization (`[Revoked]` tags), and Playground finding deduplication.
3. **CI, Containers & Developer Experience (P2 & Launch Readiness)**
   - Added one-command cross-platform local dev launchers (`scripts/dev.ps1`, `scripts/dev.sh`), production HTTPS overlay (`docker-compose.prod.yml`, `deploy/Caddyfile`, `docs/DEPLOYMENT.md`), strict upstream header allowlisting, and real Redis 7 + Docker Compose + Trivy smoke CI gates.

## Known Limitations & Honest Metrics

- **Injection Detection Scope:** Evaluated once on untouched 320-sample independent dataset (`benchmarks/data/independent_test.json`): **95.5% precision**, **40.0% block recall**, **1.9% benign FPR** at block threshold `0.85` (`63.1%` L2 recall at `0.60` flag threshold). Multi-turn framing, unlearned non-English scripts, and heavily veiled indirect paraphrases remain out of linear classifier scope.
- **PII Scope:** Regex + Verhoeff/Luhn validators target structured identifiers (email, phone, Aadhaar, PAN, credit cards, provider secrets); unstructured personal names or physical addresses require a future NER stage.
- **Verification Coverage:** Verified locally against Python 3.13 + Redis `v8.10.3` (Windows fork) + PostgreSQL `18.6`, and continuously in GitHub Actions against Python 3.12 + `redis:7-alpine` + `postgres:16-alpine` + Docker Compose + Trivy container vulnerability scanning.
