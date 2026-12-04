# GuardRail Gateway — API Contract Specification

**Version:** 2.0.0 (Audited & Synced)  
**Status:** Authoritative  
**Source of Truth:** Codebase Routes (`gateway.main.app`) & `docs/GuardRail_Gateway_7-Day_Blueprint.pdf`

---

## 1. Global Conventions & Invariants

### 1.1 Wire Compatibility
GuardRail Gateway acts as an OpenAI-compatible reverse proxy. Any client configured with `base_url="http://gateway:8080/v1"` and an `api_key` (`gr-live-...` or `gr-test-...`) can invoke the completions endpoint without client-side code modifications.

### 1.2 Common HTTP Headers
| Header Name | Type | Direction | Description |
| :--- | :--- | :--- | :--- |
| `Authorization` | String | Request | Standard Bearer token (`Bearer gr-...` or `Bearer <ADMIN_TOKEN>`) |
| `X-Request-ID` | String (UUID) | Bidirectional | Preserved if provided by client; generated (`req_<uuid4>`) if missing |
| `Retry-After` | Integer | Response | Present on `HTTP 429 Too Many Requests`; indicates cooldown in seconds |
| `Content-Type` | String | Bidirectional | `application/json` for standard requests; `text/event-stream` for streaming |

### 1.3 Standard Error Format (OpenAI Compatible)
All non-2xx responses conform to the standard OpenAI error envelope:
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
1. **Limits:** Max body 10 MB, max 200 messages, max scan length 64,000 chars per message.
2. **Auth:** SHA-256 hashed lookup in Redis / Postgres.
3. **Rate Limits:** Token bucket per key (returns `HTTP 429` with `Retry-After`).
4. **Budget:** Pre-reserve token cost against monthly budget in Redis/Postgres (returns `HTTP 429` with `monthly_budget_exceeded`).
5. **PII Redaction:** Normalized offset mapping replaces PII in original text with `[<TYPE>_<N>_<SALT>]`.
6. **Injection Evaluation (L1+L2):** Heuristics regex + pure-Python TF-IDF logistic classifier. Block mode returns `HTTP 400 Bad Request` with `code: prompt_injection_detected`.
7. **Exact-Match Cache:** Post-redaction cache lookup in Redis. Replays SSE on cache hit if `stream: true`.
8. **Routing & Fallback:** Resilient router with retry, backoff, and Redis-backed circuit breaker.
9. **Streaming Restoration:** Placeholders reconstructed across chunk splits in SSE output. Mid-stream disconnects reconcile unspent budget.
10. **Audit:** Request metadata recorded to `request_audits` (prompts never recorded unless logging enabled).

---

## 4. Admin Management API (`/admin/*`)

### 4.1 Live Telemetry Stream
`GET /admin/feed`
- Requires `Authorization: Bearer <ADMIN_TOKEN>` header strictly.
- Query-string authentication (e.g., `?token=`, `?admin_token=`, `?access_token=`, `?api_key=`) is strictly forbidden and rejected with `HTTP 401`. Browser clients must stream via `fetch()` with the `Authorization` header (never `EventSource` with a URL token).
- Emits Server-Sent Events with `event: telemetry`.
- Events carry metadata only (zero raw PII, zero prompts).
- Built-in drop-oldest backpressure (buffer 100) and keep-alive heartbeats every 15s.

### 4.2 Gateway Statistics
`GET /admin/stats`
- Returns: `total_requests`, `blocked_requests`, `blocked_rate`, `total_cost_usd`, `estimated_cost_saved_usd`, `p95_overhead_ms`, `active_keys_count`, `key_stats`.

### 4.3 Request Logs
`GET /admin/requests?limit=50&offset=0`
- Paginated request audit trail. Strictly metadata only.

### 4.4 Key Lifecycle
- `POST /admin/keys`: Returns `plaintext_key` strictly once.
- `GET /admin/keys`: Returns metadata and `key_prefix`.
- `POST /admin/keys/{key_id}/revoke`: Explicitly revokes key and invalidates auth cache.
- `PATCH /admin/keys/{key_id}`: Updates limits/budget/modes.
- `DELETE /admin/keys/{key_id}`: Deactivates key.
- `POST /admin/dry-run`: Evaluates PII findings and injection score on arbitrary input text.
- `GET /admin/events`: Administrative audit log.
