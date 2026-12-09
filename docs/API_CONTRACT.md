# GuardRail Gateway — API Contract Specification

**Version:** 2.0.0 (Audited & Synced)  
**Status:** Authoritative  
**Source of Truth:** Codebase Routes (`gateway.main.app`) & `docs/GuardRail_Gateway_7-Day_Blueprint.pdf`

---

## 1. Global Conventions & Invariants

### 1.1 Wire Compatibility
GuardRail Gateway acts as an OpenAI-compatible reverse proxy. Any client configured with `base_url="http://gateway:8080/v1"` and an `api_key` (`gr_live_...`) can invoke the completions endpoint without client-side code modifications.

### 1.2 Common HTTP Headers
| Header Name | Type | Direction | Description |
| :--- | :--- | :--- | :--- |
| `Authorization` | String | Request | Standard Bearer token (`Bearer gr_live_...` or `Bearer <ADMIN_TOKEN>`) |
| `X-Request-ID` | String (UUID) | Bidirectional | Preserved if provided by client; generated (`req_<uuid4>`) if missing |
| `traceparent`, `tracestate` | String (W3C Trace Context) | Inbound -> Upstream | Safely propagated upstream for distributed trace correlation |
| `Retry-After` | Integer | Response | Present on `HTTP 429 Too Many Requests`; indicates cooldown in seconds |
| `Content-Type` | String | Bidirectional | `application/json` for standard requests; `text/event-stream` for streaming |

#### Upstream Header Allowlist Policy
When proxying to an external OpenAI-compatible provider (`OpenAILikeProvider`), `filter_upstream_headers` (`gateway/middleware/limits.py`) strictly forwards ONLY the explicit allowlist: `accept`, `accept-encoding`, `content-type`, `traceparent`, `tracestate`, `user-agent`, and `x-request-id` (with `Content-Type`/`Accept` normalized and upstream `Authorization` set exclusively from `UPSTREAM_OPENAI_API_KEY`). Client `Authorization`, `Cookie`, `X-API-Key`, `X-Admin-Token`, and arbitrary client headers are NEVER forwarded upstream.

### 1.3 Standard Error Format (OpenAI Compatible)
All non-2xx responses (including HTTP `422` `RequestValidationError` with `"code": "validation_error"`, `413`, `429`, `502`, `504`, and all `HTTPException` responses) conform to the standard OpenAI error envelope:
```json
{
  "error": {
    "message": "Human-readable description of error.",
    "type": "invalid_request_error | authentication_error | rate_limit_error | api_error",
    "param": null,
    "code": "code_string_identifier"
  }
}
```

---

## 2. Exhaustive Route Registry

The following table documents every route exposed by `gateway.main:app`:

| Method | Path | Auth Required | Scope / Purpose |
| :--- | :--- | :--- | :--- |
| `GET` | `/` | None | Root service index and dashboard URL hint |
| `GET` | `/health` | None | Liveness health probe |
| `GET` | `/ready` | None | Readiness probe (verifies Postgres & Redis connections) |
| `GET` | `/metrics` | Admin Token (when enabled) | Prometheus / OpenMetrics scrape endpoint |
| `GET` | `/openapi.json` | None (disabled in production) | OpenAPI schema specification |
| `GET` | `/v1/models` | Client API Key | List available models |
| `POST` | `/v1/chat/completions` | Client API Key | OpenAI-compatible chat completion proxy |
| `POST` | `/admin/keys` | Admin Token | Provision a new API key (discloses plaintext secret once) |
| `GET` | `/admin/keys` | Admin Token | List all active/revoked API keys (prefixes only) |
| `POST` | `/admin/keys/{key_id}/revoke` | Admin Token | Explicitly revoke an API key |
| `PATCH` | `/admin/keys/{key_id}` | Admin Token | Update key rate limits, monthly budget, or security modes |
| `DELETE` | `/admin/keys/{key_id}` | Admin Token | Soft-delete / deactivate an API key |
| `POST` | `/admin/dry-run` | Admin Token | Test PII redaction and injection scoring without upstream proxying |
| `GET` | `/admin/events` | Admin Token | Retrieve administrative audit event trail |
| `GET` | `/admin/feed` | Admin Token (Header) | Stream real-time request telemetry via Server-Sent Events (SSE) |
| `GET` | `/admin/stats` | Admin Token | Retrieve aggregated system statistics, cost savings, and budget health |
| `GET` | `/admin/requests` | Admin Token | Paginated list of recent request audit logs (metadata only) |

---

## 3. Core Gateway API (`/v1/*`)

### 3.1 Chat Completions
`POST /v1/chat/completions`

#### Request Payload:
```json
{
  "model": "gpt-4o",
  "messages": [
    {"role": "user", "content": "Hello, my phone is 9876543210"}
  ],
  "temperature": 0.7,
  "max_tokens": 1000,
  "stream": false
}
```

#### Pipeline Lifecycles:
1. **Limits:** Max body 10 MB (enforced on both `Content-Length` and streamed chunked bodies -> `HTTP 413`), request timeout (`REQUEST_TIMEOUT_SECONDS` -> `HTTP 504`), max 200 messages, max scan length 64,000 chars per message.
2. **Auth:** SHA-256 hashed lookup with constant-time comparison (`hmac.compare_digest`) in bounded auth cache + Redis revocation/version check / Postgres.
3. **Rate Limits:** Atomic Lua token bucket per key in Redis (returns `HTTP 429` with `Retry-After`).
4. **Budget:** Pre-reserve estimated token cost against monthly budget in Redis/Postgres and reconcile in `finally` on abnormal exits (returns `HTTP 429` with `monthly_budget_exceeded`).
5. **PII Redaction:** Normalized offset mapping replaces PII in original text with `[<TYPE>_<N>_<SALT>]` or SHA-256 hash, honoring per-type `pii_type_config` actions (including `"block"` -> `HTTP 400`).
6. **Injection Evaluation (L1+L2):** Startup-cached heuristics regex + pure-Python TF-IDF logistic classifier (fail-closed on weight corruption). Block mode rejects scores `>= classifier_threshold_block` with `HTTP 400 Bad Request` (`code: prompt_injection_detected`); scores `>= classifier_threshold` preserve `"flag"` decisions.
7. **Exact-Match Cache:** Post-redaction canonical cache lookup in Redis (with keyed HMAC digest of redacted PII values scoped per `key_id`); skips `tools`/`tool_choice`/`tool_calls`/`n > 1`/`temperature > 0`. Replays SSE on cache hit when `stream: true`.
8. **Routing & Fallback:** Resilient router with retry, backoff, and Redis-backed circuit breaker (strips sensitive inbound headers via `filter_upstream_headers`).
9. **Streaming Restoration:** Independent per-choice (`n > 1`) and per-tool-call argument buffers reconstruct request-scoped PII placeholders across arbitrary chunk splits in SSE output; skipped on incomplete streams.
10. **Audit:** Request metadata recorded to `requests` (`RequestAudit`) for allowed, cached, blocked, rate-limited, and budget-exceeded requests.

---

## 4. Admin Management API (`/admin/*`)

### 4.1 Live Telemetry Stream
`GET /admin/feed`
- Requires `Authorization: Bearer <ADMIN_TOKEN>` header strictly.
- Query-string authentication (e.g., `?token=`, `?admin_token=`, `?access_token=`, `?api_key=`, `?authorization=`) is strictly forbidden and rejected with `HTTP 401`. Browser clients must stream via `fetch()` with the `Authorization` header (never `EventSource` with a URL token).
- Emits Server-Sent Events with `event: telemetry` and canonical `decision` (`allow`, `block`, `flagged`, `cached`, `rate_limited`, `budget_exceeded`, `error`).
- Events carry metadata only (zero raw PII, zero prompts).
- Built-in drop-oldest backpressure (buffer 100) and keep-alive heartbeats every 15s.

### 4.2 Gateway Statistics
`GET /admin/stats`
- Returns: `total_requests`, `blocked_requests` (HTTP 400/403/429), `blocked_rate`, `total_cost_usd`, `estimated_cost_saved_usd` (computed via `calculate_cost` from cached audit rows), `p95_overhead_ms`, `active_keys_count`, `key_stats` (including `monthly_spend_usd` from `SpendMonthly`).

### 4.3 Request Logs
`GET /admin/requests?limit=50&offset=0&decision=<decision>`
- Paginated request audit trail (supports optional `decision` filter: `allow`, `block`, `flagged`, `cached`, `rate_limited`, `budget_exceeded`, `error`). Strictly metadata only.

### 4.4 Key Lifecycle & Admin Operations
- `POST /admin/keys`: Returns `CreateKeyResponse` (`id`, `name`, `key_prefix`, `plaintext_key`, `rate_limit_rpm`, `burst`, `monthly_budget_usd`, `created_at`). `plaintext_key` is returned strictly once.
- `GET /admin/keys`: Returns `list[KeyDetailResponse]` (`id`, `name`, `key_prefix`, `rate_limit_rpm`, `burst`, `monthly_budget_usd`, `allowed_models`, `pii_mode`, `pii_type_config`, `injection_mode`, `restore_pii`, `active`, `created_at`, `revoked_at`).
- `POST /admin/keys/{key_id}/revoke`: Returns `KeyDetailResponse`; explicitly revokes key and invalidates auth cache.
- `PATCH /admin/keys/{key_id}`: Returns `KeyDetailResponse`; updates limits/budget/modes.
- `DELETE /admin/keys/{key_id}`: Returns `KeyDetailResponse`; deactivates key.
- `POST /admin/dry-run`: Returns `DryRunResponse` (`redacted_messages`, `pii_detected_counts`, `injection_score`, `injection_decision`, `injection_findings`: list of `{rule_id, severity, reason}`).
- `GET /admin/events`: Returns `list[AdminEventResponse]` (`id`, `action`, `target`, `actor`, `ts`).
