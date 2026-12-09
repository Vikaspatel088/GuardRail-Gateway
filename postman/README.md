# GuardRail Gateway — Postman Collection & API Test Suite

This directory provides both **Postman v3 Git-native YAML** files and an importable **Postman v2.1 JSON** export covering all GuardRail Gateway FastAPI routes with positive and negative assertions.

> **Security notice:** Committed environments intentionally leave `admin_token` and `client_api_key` empty (`""`). Pass an ephemeral `ADMIN_TOKEN` via `--env-var` or Postman's secret environment at runtime — never commit credentials or production tokens.

---

## Files Included

| Path | Format | Purpose |
| :--- | :--- | :--- |
| `postman/collections/GuardRail Gateway/` | Postman v3 YAML | Git-native multi-file collection (`definition.yaml` + `*.request.yaml`) for `postman collection lint/run` |
| `postman/environments/Local Dev.environment.yaml` | Postman v3 YAML | Local dev target URL (`http://127.0.0.1:8080`) with empty secret placeholders |
| `postman/GuardRail_Gateway.postman_collection.json` | Postman v2.1 JSON | Importable into Postman UI and directly executable via `newman` |
| `postman/Local_Dev.postman_environment.json` | Postman v2.1 JSON | Matching Newman / Postman environment template |

---

## Test Coverage Breakdown (46 Requests Across 8 Folders)

1. **01 - System & Observability:** `GET /`, `GET /health`, `GET /ready`, unauthenticated `GET /metrics` (`401`), authenticated `GET /metrics` (`200`).
2. **02 - Admin & API Key Lifecycle:** invalid admin token (`401`), query-param `/admin/feed?token=...` rejection (`401`), `/admin/stats` (`200`), `POST /admin/keys` (`201`), `GET /admin/keys` secret exclusion (`200`), `PATCH /admin/keys/{key_id}` (`200`), `GET /admin/events` (`200`).
3. **03 - Client Authentication & Model Scoping:** `/v1/models` missing auth (`401`), invalid key (`401`), invalid prefix (`401 invalid_api_key_format`), valid key (`200`), disallowed model enforcement (`403 model_not_allowed`).
4. **04 - PII Redaction & Per-Type Blocking:** `POST /admin/dry-run` masking email & formatted phone `+1-555-019-2834`, `POST /v1/chat/completions` mock completion with `restore_pii=true`, per-type `secret=block` rejecting runtime synthetic `AKIA...` (`400 pii_detected`).
5. **05 - Prompt Injection Defense:** benign allow (`200`), adversarial override blocked before upstream (`400`), dry-run rule deduplication verification (`200`).
6. **06 - Rate Limits & Error Envelopes:** burst-2 key testing two admitted requests (`200`, `200`) and third rapid request rate-limited (`429 rate_limit_exceeded` + `Retry-After`), empty messages schema failure (`422 validation_error`), oversized `max_tokens` rejection (`400 max_tokens_exceeded`).
7. **07 - Streaming SSE & Revocation:** `stream: true` + `include_usage: true` asserting `text/event-stream`, `role`, `finish_reason`, `usage`, restored PII, and `data: [DONE]`; immediate key revocation (`POST /admin/keys/{id}/revoke` -> next `/v1/models` returns `401`); primary test key cleanup via `DELETE /admin/keys/{id}`; and `GET /admin/requests` verification ensuring no raw prompts/secrets appear in audit logs.
8. **08 - PII Boundaries, Multi-Choice, Tools, Cache Isolation & Budget Cap:** Aadhaar Verhoeff (`2345 6789 0124` vs `2345 6789 0125`), PAN (`ABCPE1234F` vs `ABCZE1234F`), Credit Card Luhn (`4000 0011 2233 4451` vs `4000 0011 2233 4452`), phone boundary (`+91 9876543210` vs `ID 19876543210`), `tool_calls` arguments redaction, Tenant A cache hit (`X-Cache-Lookup: HIT`) + Tenant B cross-tenant miss isolation, multi-choice `n=2` cache skip (`200 SSE`), monthly micro-budget hard stop (`429 monthly_budget_exceeded`), and expanded audit redaction verification.

> **Concurrency, Fail-Closed Redis & Multi-Choice Delta Note:** Parallel concurrency (200-worker Lua bucket bursts), Redis outage `503` fail-closed verification, and per-choice/per-tool-call split SSE chunk delta reconstruction are also verified deterministically in `tests/integration/test_ratelimit_concurrency.py`, `tests/integration/test_fail_closed.py`, `tests/unit/test_p1_hardening_sprint.py`, and `tests/integration/test_auth_cache_multiprocess.py` (CI Redis 7).

---

## Running Locally Against the Mock Provider

### Option A — Via `npx newman` (No Global Install Required)

1. Start the local GuardRail Gateway backend (`MOCK_PROVIDER_ENABLED=true` on `http://127.0.0.1:8080`) with your local dev `ADMIN_TOKEN`. For live `429` rate-limit and `/ready` Redis tests on Windows without Docker, ensure a Redis-compatible listener is running on `127.0.0.1:6379`.
2. Execute the suite:
   ```powershell
   npx --yes newman run postman/GuardRail_Gateway.postman_collection.json `
     -e postman/Local_Dev.postman_environment.json `
     --env-var "admin_token=$env:ADMIN_TOKEN"
   ```

### Option B — Via Postman CLI (Requires Global CLI Installation Approval)

```powershell
# Optional installation (requires explicit approval if managed globally):
npm install -g postman-cli

postman collection lint "postman/collections/GuardRail Gateway"
postman environment lint "postman/environments/Local Dev.environment.yaml" --fail-severity warning
postman collection run "postman/collections/GuardRail Gateway" `
  -e "postman/environments/Local Dev.environment.yaml" `
  --env-var "admin_token=$env:ADMIN_TOKEN"
```
