# GuardRail Gateway — Architecture & Implementation Plan

## 1. System Overview
GuardRail Gateway is a self-hosted, OpenAI-compatible reverse proxy providing real-time PII detection and redaction, prompt injection detection, token-bucket rate limiting, monthly budget enforcement, semantic caching, resilient multi-provider routing with circuit breakers, and tamper-resistant audit logging.

Clients connect by replacing their API base URL:
`base_url = "http://localhost:8080/v1"`
All requests preserve the OpenAI standard payload schema, Server-Sent Events (SSE) streaming format, and standard error structures.

---

## 2. Middleware Execution Pipeline
To ensure strict security and performance guarantees, the pipeline execution order is strictly deterministic and ordered as follows:

```
[Client Request (OpenAI SDK)]
             │
             ▼
┌──────────────────────────────────────────────┐
│ 1. Request Limits (Max body, tokens, timeout)│
└──────────────────────────────────────────────┘
             │
             ▼
┌──────────────────────────────────────────────┐
│ 2. Authentication (SHA-256 key lookup)       │
└──────────────────────────────────────────────┘
             │
             ▼
┌──────────────────────────────────────────────┐
│ 3. Rate Limit & Budget Check (Atomic Redis)  │
└──────────────────────────────────────────────┘
             │
             ▼
┌──────────────────────────────────────────────┐
│ 4. PII Redaction + Normalization             │
└──────────────────────────────────────────────┘
             │
             ▼
┌──────────────────────────────────────────────┐
│ 5. Injection Check (Heuristics + Classifier) │
└──────────────────────────────────────────────┘
             │
             ▼
┌──────────────────────────────────────────────┐
│ 6. Cache Lookup (Redacted text query)        │
└──────────────────────────────────────────────┘
        │ Hit                 │ Miss
        │                     ▼
        │        ┌────────────────────────────┐
        │        │ 7. Provider Router         │
        │        │    (Retries, Fallback, CB) │
        │        └────────────────────────────┘
        │                     │
        ▼                     ▼
┌──────────────────────────────────────────────┐
│ Provider Response                            │
└──────────────────────────────────────────────┘
             │
             ▼
┌──────────────────────────────────────────────┐
│ Cache Store (Redacted response only)         │
└──────────────────────────────────────────────┘
             │
             ▼
┌──────────────────────────────────────────────┐
│ PII Restoration (Memory-only lookup table)   │
└──────────────────────────────────────────────┘
             │
             ▼
[Client Response (SSE or JSON)]
```

### Rationale for Pipeline Order:
1. **Request Limits first**: Drops malformed or oversized payloads immediately before spending CPU cycles or memory.
2. **Authentication second**: Discards unauthenticated requests before checking rates, budgets, or processing content.
3. **Rate Limits & Budgets third**: Protects internal resources and upstream spend without running heavy NLP or regex detection.
4. **PII Redaction fourth**: Runs before the cache lookup and provider forwarding. This guarantees that:
   - Cache keys and stored cache values contain **zero raw PII**.
   - Upstream providers (and any fallback providers) **never observe raw PII**.
   - Log entries never store raw PII.
5. **Injection Check fifth**: Evaluates normalized text against heuristics and classification.
6. **Cache Lookup sixth**: If a cache hit occurs, upstream routing is bypassed entirely.
7. **Provider Router seventh**: Dispatches to Provider A, falling back to Provider B if Provider A fails or trips the circuit breaker.
8. **PII Restoration**: Replaces temporary unguessable placeholders (`[EMAIL_1_salted]`) with the original client data in memory before streaming or returning to the client.

---

## 3. Repository Architecture & Layout
```
guardrail-gateway/
├── gateway/
│   ├── __init__.py
│   ├── main.py              # Application lifecycle, middleware stack & routes
│   ├── config.py            # Environment-backed Pydantic settings
│   ├── schemas.py           # OpenAI-compatible request/response Pydantic models
│   ├── middleware/
│   │   ├── __init__.py
│   │   ├── limits.py        # Request size, message count & token bounds
│   │   ├── auth.py          # Fast SHA-256 key lookup & header validation
│   │   ├── ratelimit.py     # Atomic Redis Lua token bucket & budget
│   │   ├── pii.py           # PII redaction & memory-based restoration
│   │   ├── injection.py     # Layered prompt injection verification
│   │   └── cache.py         # Exact and semantic caching layer
│   ├── providers/
│   │   ├── __init__.py
│   │   ├── base.py          # Abstract provider interface
│   │   ├── openai_like.py   # Upstream OpenAI/compatible HTTP client
│   │   ├── mock.py          # Deterministic mock provider for local/CI test
│   │   ├── router.py        # Multi-provider dispatcher & fallback
│   │   └── breaker.py       # Distributed Redis-backed circuit breaker
│   ├── detectors/
│   │   ├── __init__.py
│   │   ├── normalize.py     # NFKC, zero-width, bidi, homoglyphs
│   │   ├── heuristics.py    # L1 injection rules & patterns
│   │   ├── classifier.py    # L2 TF-IDF + Logistic Regression (NumPy/JSON)
│   │   └── pii_rules.py     # Verhoeff (Aadhaar), Luhn (Cards), PAN checks
│   ├── storage/
│   │   ├── __init__.py
│   │   ├── redis.py         # Async Redis connection pool & health checks
│   │   ├── db.py            # SQLAlchemy 2 async session engine
│   │   ├── models.py        # Declarative ORM models (API keys, requests, admin)
│   │   └── alembic/         # Versioned database migrations
│   ├── metrics.py           # Prometheus instrumentation & histograms
│   ├── audit.py             # Structured audit logger & prompt scrubber
│   └── admin_api.py         # Key management, stats, and SSE event feed
├── dashboard/               # React + TypeScript + Vite + Tailwind + Recharts
├── benchmarks/              # Datasets, training scripts, scorecard runner
├── tests/
│   ├── unit/                # Fast isolated component tests
│   ├── integration/         # Database, Redis & Middleware integration tests
│   └── e2e/                 # Full gateway pipeline & OpenAI SDK verification
├── Dockerfile               # Multi-stage minimal non-root image
├── docker-compose.yml       # Gateway, Postgres, Redis, Mock services
├── Makefile                 # Development, test, lint, typecheck commands
├── THREAT_MODEL.md          # Architectural threat boundaries & limitations
├── SECURITY.md              # Vulnerability disclosure & posture
└── README.md                # Project documentation & scorecard results
```

---

## 4. State & Persistence Responsibilities

### PostgreSQL (Durable Audit, Keys, Budgets)
- `api_keys`: Hashed API credentials, RPM/burst limits, monthly budget caps, allowed models, active/revoked states.
- `requests` (audit log): Metadata of every request: timestamps, model, provider, status, latency, gateway overhead, token counts, cost, and JSON decision metadata. **Never persists raw prompt text by default.**
- `request_payloads`: Optional payload storage strictly when explicit audit logging is enabled; subject to automatic TTL expiration.
- `spend_monthly`: Rebuilt monthly spend ledger ensuring auditability across billing cycles.
- `admin_events`: Tamper-evident log of key creations, revocations, and configuration updates.

### Redis (High-Throughput Distributed State)
- `rl:{key_id}`: Atomic token bucket state managed via Lua script.
- `budget:{key_id}:{YYYY-MM}`: Atomic running spend tracked via `INCRBYFLOAT`.
- `cache:{scope_hash}:{prompt_hash}`: Cached responses with configured TTL.
- `cacheidx:{scope_hash}`: Approximate nearest-neighbor / similarity index.
- `cb:{provider}`: Shared circuit breaker state (closed, open, half-open) and failure timestamps.
- `feed`: Pub/Sub event channel powering real-time dashboard live-traffic streaming.

---

## 5. Security Strategy & Blueprint Alignment
1. **API Keys**: Format `gr_live_` + 32 random bytes (256-bit entropy). Keys are hashed with SHA-256 before database insertion. Constant-time comparison prevents timing attacks. Plaintext is returned exactly once upon creation.
2. **Fail-Closed Operations**: When Redis or database dependencies become unreachable, gateway authentication and rate limiting default to fail-closed (HTTP 503) to prevent security bypass under outage conditions.
3. **Prompt Leakage Prevention**: Custom logging filters intercept and redact prompt text from log streams. Persisted request audits only store sanitized metadata.
4. **No Insecure Deserialization**: Classifier weights are serialized strictly as JSON/NumPy arrays verified by SHA-256 checksums at load time; pickle and joblib are banned.
5. **No Secret Leakage**: Upstream provider API keys and authorization headers are scrubbed from all client error responses.

---

## 6. Testing Strategy
- **Unit Tests**: Test each individual component (validators, normalizers, hashers, schemas) in complete isolation.
- **Hypothesis Property Tests**: Fuzz regexes and parsers with arbitrary inputs to verify ReDoS immunity and length bounds.
- **Integration Tests**: Verify database transactions, Alembic migrations, Redis Lua execution, and mock provider failover.
- **End-to-End Tests**: Run full request cycles using the official OpenAI Python SDK, asserting compatibility for both streaming SSE and non-streaming modes.

---

## 7. Seven-Day Phased Execution Plan
- **Day 1**: Core skeleton, OpenAI-compatible API schemas & mock provider, API key lifecycle & hashing, DB/Redis foundation, request limits, audit schema.
- **Day 2**: Redis Lua token bucket rate limiting, monthly budget tracking, exact/semantic cache, provider router & circuit breaker.
- **Day 3**: Text normalizer (NFKC, zero-width, bidi, homoglyphs), PII engine (Aadhaar, Luhn, PAN), salted placeholder restoration, L1 injection heuristics.
- **Day 4**: L2 TF-IDF classifier (JSON/NumPy artifacts), benchmark dataset assembly, scorecard generation, 85%+ test coverage.
- **Day 5**: Performance profiling (k6 load testing), security hardening against the 18 controls, Admin API & SSE feed.
- **Day 6**: Dashboard build (React/Vite/Tailwind), live traffic inspector, playground, dark theme tokens.
- **Day 7**: Documentation, Threat Model, CI/CD security workflows, release packaging (v0.1.0).

---

## 8. Dashboard UX Spec Direction
The frontend will be built as a high-performance developer cockpit adhering to:
- Deep charcoal/navy dark-mode palette with refined emerald/amber/crimson semantic indicators.
- Live traffic streaming inspector with granular timeline latency breakdown (Gateway overhead vs Upstream latency).
- Interactive Playground showing side-by-side prompt diffing (Original vs Redacted vs Upstream).
- Zero localStorage storage for admin credentials (memory-only token session).
