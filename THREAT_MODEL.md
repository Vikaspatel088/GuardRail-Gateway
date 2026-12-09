# GuardRail Gateway — Threat Model

This document specifies the architectural threat model for **GuardRail Gateway**, analyzing attack surfaces, adversary profiles, threat vectors, and mitigations per the STRIDE framework.

---

## 1. System Scope & Trust Boundaries

GuardRail Gateway sits as an inline reverse proxy between untrusted downstream clients (web applications, agent harnesses, end users) and trusted/semi-trusted upstream LLM inference providers (OpenAI, Anthropic, vLLM, self-hosted models).

### Trust Boundaries:
1. **Client Boundary**: Public Internet / Untrusted Network $\rightarrow$ GuardRail Reverse Proxy.
2. **State & Cache Boundary**: GuardRail Core $\rightarrow$ Redis 7 (Token bucket, circuit breaker, exact-match cache).
3. **Audit & Metadata Boundary**: GuardRail Core $\rightarrow$ PostgreSQL 16+ (or SQLite in local/unit tests) for key metadata, audit records, spend ledger.
4. **Upstream LLM Boundary**: GuardRail Core $\rightarrow$ Upstream Model Providers (HTTPS, external third-party).

---

## 2. Adversary Personas & Objectives

- **Malicious Downstream User / Attacker**:
  - Exfiltrate system prompts, developer setup directives, or confidential training prompts.
  - Smuggle direct/indirect prompt injections via encoded, multilingual, or roleplaying payloads.
  - Inject PII (Email, Phone, Aadhaar, PAN, Credit Cards, API Secrets) to pollute downstream logs or trigger data exfiltration.
  - Exhaust key quotas via concurrent race conditions or burst rate limits.
- **Untrusted / Compromised Upstream Provider**:
  - Echo or leak restored PII tokens back to clients or unauthenticated channels.
  - Return malicious payloads or oversized SSE streams designed to exhaust client memory.
- **Network / Timing Observer**:
  - Attempt timing side-channel attacks against API key lookup or authentication paths.
  - Monitor cache hits/misses to infer queries from other tenants.

---

## 3. STRIDE Threat Analysis & Mitigations

| Threat ID | STRIDE Category | Vector & Attack Scenario | Gateway Mitigation & Engineering Defense | Verification Status |
|:---|:---|:---|:---|:---|
| **TM-01** | **Spoofing** | API key forgery, prefix guessing, or timing side-channel attack. | Prefix extraction (`gr_live_` + 8 chars), SHA-256 hashing of high-entropy keys (`secrets.token_hex(24)`), and `hmac.compare_digest` constant-time comparison. Unset/invalid admin tokens reject with 401/403 (timing-safe comparison on `/admin/*` and `/metrics`). | **Verified on SQLite; cross-worker Redis cache invalidation tested on fakeredis (real Redis verified in CI)** |
| **TM-02** | **Tampering** | Forged placeholder attack: injecting fake `[EMAIL_1_xxxx]` tokens into prompts to steal restored PII. | Random cryptographically secure 4-byte hex salt generated per request (`secrets.token_hex(4)`). Pre-existing bracket sequences escaped; unmatched/cross-request placeholders pass through unreplaced across non-streaming, streaming content (`n >= 1`), and streaming `tool_calls`. | **Verified in unit/integration tests** |
| **TM-03** | **Repudiation** | Client disputes API usage, cost, or blocked injection attempts. | Gateway decisions (allow, PII/injection blocks, rate limits, budget denials, upstream failures, streaming disconnects) persist synchronously to `requests` (`RequestAudit`) with reconciled spend and metadata only. (`AsyncAuditQueue` exists as a bounded 5,000-item standby batch writer in `gateway/audit_queue.py` and is not on the default request hot path.) | **Verified on SQLite/unit-integration tests** |
| **TM-04** | **Information Disclosure** | PII leak to upstream provider, logs, or cache storage. | Linear regex scanner with Luhn and Verhoeff algorithmic validators and per-type `pii_type_config` blocking. Offsets mapped from NFKD/NFKC + diacritic/homoglyph normalized text back to original text. `LogRedactionFilter` scrubs secrets in both `msg` and `args`; upstream requests forward only allowlisted trace/media headers via `filter_upstream_headers` (`Authorization`/`Cookie`/`X-API-Key` stripped). | **Verified in unit/integration tests and fakeredis cache isolation tests (real Redis 7 verification in CI)** |
| **TM-05** | **Denial of Service** | Concurrency race condition on rate limits, oversized chunked bodies, or ReDoS. | Atomic Redis Lua token bucket with burst capacity. Pure ASGI `RequestSecurityMiddleware` enforces `MAX_REQUEST_BODY_BYTES` (10 MB) on both `Content-Length` and chunked bodies (`HTTP 413`) plus `request_timeout_seconds` (`HTTP 504`). Linear regexes capped at `64,000` chars per text item. | **Verified in unit/integration tests (real Redis 7 concurrency verified in CI)** |
| **TM-06** | **Elevation of Privilege** | Cross-tenant cache poisoning or differing-PII false cache hits. | Cache keys hash API `key_id`, `model`, canonical post-redaction messages, keyed HMAC-SHA256 digest of redacted PII values, and output parameters (`temperature`, `max_tokens`, `seed`); skips `tools`/`tool_choice`/`tool_calls`/`n > 1`/`temperature > 0`. Zero raw PII stored in Redis. | **Tested on fakeredis (real Redis 7 verification in CI)** |
| **TM-07** | **Evasion Bypass** | Prompt injection smuggled via homoglyphs, combining diacritics, zero-width characters, spacing/punctuation, leetspeak, or unpadded/URL-safe Base64/Hex encoding. | NFKD diacritic stripping (`0x0300-0x036F`), NFKC + homoglyph folding, bidi control stripping, 3+ letter punctuation/space collapsing, leetspeak substitution, bounded decode-and-rescan (10 KB cap, depth 1), ChatML/Llama delimiter rules, and fail-closed SHA-256 verified TF-IDF Logistic Regression classifier. | **Verified in unit/benchmark tests: 40.0% block recall / 95.5% precision / 1.9% benign FPR on independent suite; known limits in `benchmarks/scorecard.md`** |

---

## 4. Fail-Closed Guarantees

- **Redis Outage**: When `REDIS_FAIL_CLOSED=true` (default), authentication, rate limiting, and budget checks reject traffic with HTTP 503 if Redis is unreachable (**tested on fakeredis / mocked outages; real Redis verification pending CI**).
- **Scan Overflow**: If an incoming request exceeds `MAX_REQUEST_BODY_BYTES` (10 MB) it returns HTTP 413; if any individual message or multimodal text part exceeds `MAX_SCAN_CHAR_LEN` (`64,000` characters in `gateway/main.py`), the request is rejected immediately with HTTP 400 (fail safe).
- **Circuit Breaker**: Backed by Redis (`gateway/providers/breaker.py`) with `circuit_breaker_failure_threshold = 3` consecutive failures and `circuit_breaker_cooldown_seconds = 5.0` seconds before admitting a single half-open probe via atomic Redis `SET ... NX EX` lock (**tested on fakeredis; real Redis verification pending CI**).
