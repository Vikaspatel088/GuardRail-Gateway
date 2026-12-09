<p align="center">
  <img src="docs/assets/banner.svg" alt="GuardRail Gateway" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/Vikaspatel088/GuardRail-Gateway/actions/workflows/ci.yml">
    <img src="https://github.com/Vikaspatel088/GuardRail-Gateway/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI Quality Gate" />
  </a>
  <img src="https://img.shields.io/badge/python-3.12%2B-3776ab?logo=python&logoColor=white" alt="Python 3.12+" />
  <img src="https://img.shields.io/badge/fastapi-0.115%2B-009688?logo=fastapi&logoColor=white" alt="FastAPI" />
  <img src="https://img.shields.io/badge/dashboard-React%20%2B%20Vite-61dafb?logo=react&logoColor=black" alt="React Dashboard" />
  <a href="LICENSE">
    <img src="https://img.shields.io/badge/license-MIT-10b981" alt="MIT License" />
  </a>
</p>

> **An OpenAI-compatible LLM security gateway with PII redaction, prompt-injection defenses, Redis rate limiting, spend controls, tenant-isolated caching, and an operations dashboard.**

---

## Live Workflow Demo

<p align="center">
  <img src="docs/assets/demo.gif" alt="GuardRail Gateway Workflow Demo" width="90%" />
</p>

---

## Why GuardRail Gateway?

Teams integrating OpenAI-compatible SDKs often need enforceable security controls *before* user prompts hit external model APIs—and observability *without* storing raw prompts or sensitive PII in logs.

GuardRail Gateway sits cleanly in front of upstream providers (or a built-in deterministic mock provider for local development) to enforce:

- **Drop-In OpenAI Compatibility:** Supports `/v1/chat/completions` (blocking & SSE `stream=true`, multi-choice `n > 1`, `tool_calls`, `stream_options.include_usage`) and `/v1/models` with standard OpenAI JSON error envelopes.
- **Deterministic PII Redaction & Streaming Restoration:** Detects emails, Indian mobile & international E.164 phones, Aadhaar (Verhoeff checksum), PAN, credit cards (Luhn checksum), and provider secrets (`sk-`, `ghp_`, `github_pat_`, `AKIA...`) after NFKC/NFKD normalization—with per-request salted placeholders and optional streaming reconstruction without cross-request leakage.
- **Layered Prompt-Injection Defense:** Combines L1 linear heuristics and obfuscation/decoding checks with a SHA-256 checksum-verified L2 TF-IDF + Logistic Regression classifier (`allow`, `flag`, and `block` actions).
- **Atomic Rate Limits & Monthly Spend Budgets:** Redis Lua token-bucket RPM/burst enforcement and monthly USD budget reservation/reconciliation backed by PostgreSQL durability, defaulting to **fail-closed (`HTTP 503`)** on Redis outages (`REDIS_FAIL_CLOSED=true`).
- **Tenant-Isolated Post-Redaction Caching:** Hashes canonicalized redacted prompts plus keyed HMAC-SHA256 digests of original PII values scoped by API `key_id`, ensuring raw PII never enters Redis and incomplete streams are never cached.
- **Real-Time Operations Dashboard:** React + TypeScript console with Overview telemetry, SSE Live Traffic monitoring, Playground dry-run simulator, Policy configuration, and one-time API key provisioning.

---

## Architecture

```text
Client (OpenAI SDK / curl / Dashboard)
   │  Authorization: Bearer gr_live_...
   ▼
GuardRail Gateway (FastAPI + Pure ASGI RequestSecurityMiddleware)
   ├─ 1. Request Body Size Cap (413, Content-Length & chunked) + Timeout Guard (504)
   ├─ 2. Auth & Key Cache (SHA-256 key hash + hmac.compare_digest + Redis revocation)
   ├─ 3. Atomic Redis Lua Token Bucket (RPM/burst) & Monthly Budget Reservation
   ├─ 4. PII Engine (NFKD/NFKC + Verhoeff + Luhn + Entropy + per-type block/mask/hash/off)
   ├─ 5. Layered Injection Defense (L1 Heuristics + fail-closed SHA-256 TF-IDF Classifier)
   ├─ 6. Tenant-Isolated Post-Redaction Cache (zero raw PII persisted in Redis)
   ├─ 7. Resilient Provider Router (retries, Redis circuit breaker, strict header allowlist)
   └─ 8. Per-Choice / Tool-Call SSE PII Restoration + Synchronous RequestAudit + Prometheus /metrics
```

---

## Quickstart

### Option 1 — Full Docker Compose Stack (Recommended for Full Redis & PostgreSQL Parity)

> **Prerequisites:** Docker Engine + Docker Compose v2

```bash
export ADMIN_TOKEN="$(openssl rand -hex 32)"
export CACHE_HMAC_SECRET="$(openssl rand -hex 32)"
docker compose up -d --build
```

Verify services:
- **Operations Dashboard:** `http://localhost:3000` (Nginx proxy -> FastAPI gateway)
- **Gateway API:** `http://localhost:8080` (`/`, `/health`, `/ready`, `/v1/chat/completions`, `/admin/*`)

Shut down cleanly:
```bash
docker compose down          # keep database volumes
docker compose down -v       # remove containers and volumes
```

---

### Option 2 — Local Development (One Command, Windows & Linux/macOS)

> **Prerequisites:** Python 3.12+ and Node.js 20+

1. **Install dependencies:**
   ```bash
   python -m venv .venv
   # Windows PowerShell:
   .venv\Scripts\Activate.ps1
   # Linux / macOS:
   source .venv/bin/activate

   pip install -r requirements.txt -r requirements-dev.txt
   cd dashboard && npm install && cd ..
   ```

2. **Launch backend + dashboard together:**
   - **Windows PowerShell:**
     ```powershell
     .\scripts\dev.ps1
     ```
   - **Linux / macOS:**
     ```bash
     ./scripts/dev.sh
     ```
   - Opens Dashboard UI on `http://127.0.0.1:3000` and Gateway API on `http://127.0.0.1:8080`.
   - Generates an ephemeral dev `ADMIN_TOKEN` cleanly if none is set. If Redis (`127.0.0.1:6379`) is absent locally, logs a warning and sets `REDIS_FAIL_CLOSED=false` in that dev shell only so you can test the UI and mock proxy locally. (Production and `.env.example` keep `REDIS_FAIL_CLOSED=true`.)

3. **Manual two-terminal alternative:**
   ```bash
   cp .env.example .env
   # Set ADMIN_TOKEN in .env (e.g. openssl rand -hex 32)
   uvicorn gateway.main:app --host 127.0.0.1 --port 8080 --reload
   ```
   ```bash
   cd dashboard && npm run dev
   ```

---

## API Usage Example

1. **Provision a synthetic client key via Admin API:**
   ```bash
   curl -s -X POST http://127.0.0.1:8080/admin/keys \
     -H "Authorization: Bearer ${ADMIN_TOKEN}" \
     -H "Content-Type: application/json" \
     -d '{"name":"demo-app","rate_limit_rpm":60,"burst":10,"monthly_budget_usd":25}'
   ```

2. **Send an OpenAI-compatible request (mock mode enabled by default for safe testing):**
   ```bash
   curl -s -X POST http://127.0.0.1:8080/v1/chat/completions \
     -H "Authorization: Bearer ${CLIENT_KEY}" \
     -H "Content-Type: application/json" \
     -d '{
       "model": "gpt-4o",
       "messages": [
         {"role": "user", "content": "Send status update to ops@example.com or +1-555-019-2834."}
       ]
     }'
   ```

3. **Or use the official Python OpenAI SDK:**
   ```python
   from openai import OpenAI

   client = OpenAI(base_url="http://127.0.0.1:8080/v1", api_key="gr_live_your_key_here")
   resp = client.chat.completions.create(
       model="gpt-4o",
       messages=[{"role": "user", "content": "Summarize zero-trust networking."}],
   )
   print(resp.choices[0].message.content)
   ```

See [docs/API_CONTRACT.md](docs/API_CONTRACT.md) for streaming SSE schemas, Admin endpoints, error envelopes, and upstream header forwarding allowlists.

### Postman Collection & Newman Verification

Git-native Postman v3 YAML definitions (`postman/collections/GuardRail Gateway/`) and the Newman-compatible v2.1 JSON export (`postman/GuardRail_Gateway.postman_collection.json`) cover **46 requests across 8 folders** (`48` executed requests / `78` assertions in Newman via collection test scripts), including positive and negative tests for `/health`, `/ready`, `/metrics`, `/v1/models`, `/v1/chat/completions`, key lifecycle, PII redaction/blocking, prompt injection, rate limiting, monthly budgets, tenant cache isolation, and SSE streaming. See [postman/README.md](postman/README.md) for usage without committing tokens.

---

## Dashboard Walkthrough

The Graphite + Sage React console serves static SPA assets via unprivileged Nginx (`UID 101`) and proxies `/v1/*` and `/admin/*` directly to FastAPI with SSE buffering disabled:

1. **Overview:** Real-time request totals, allow/block/cached breakdown, active key budget utilization, and saved-cost/token estimates vs actual provider usage.
2. **Live Traffic:** Real-time SSE request stream (Header Bearer auth only, never URL query strings), filterable by decision/model/key, with safe metadata drawer.
3. **Playground:** Interactive dry-run pipeline simulator (`/admin/dry-run`) showing normalized PII redaction masks, heuristic/classifier findings, and policy actions before upstream execution.
4. **API Keys:** One-time secret key provisioning (`gr_live_...`), immediate revocation (`POST /admin/keys/{id}/revoke`), permanent deletion (`DELETE /admin/keys/{id}`), and rate/budget controls.
5. **Policy:** Per-key PII mode (`mask`, `hash`, `block`, `off`), per-entity overrides, restoration toggle, and injection defense mode with explicit confirmation before weakening guardrails.

---

## Dashboard Screenshots

*All screenshots below are captured from the running local application using synthetic demo data, masked key prefixes, and redacted PII placeholders.*

| Overview & Budget Telemetry | Live SSE Request Feed |
| :---: | :---: |
| ![Overview](docs/assets/overview.png) | ![Live Traffic](docs/assets/live-traffic.png) |

| Security & PII Playground | Per-Key Policy Controls |
| :---: | :---: |
| ![Playground](docs/assets/playground.png) | ![Policy](docs/assets/policy.png) |

<details>
<summary>View API Key Management & Light Stone Theme Screenshots</summary>

| API Key Management (Dark Graphite) | Overview (Light Stone Theme) |
| :---: | :---: |
| ![API Keys](docs/assets/keys.png) | ![Overview Light](docs/assets/overview-light.png) |

</details>

---

## Configuration Reference

All variables are documented in [.env.example](.env.example). Critical settings include:

| Variable | Default | Description |
| :--- | :--- | :--- |
| `ADMIN_TOKEN` | *(unset / disabled)* | Bearer token required for `/admin/*` and `/metrics` (must be set before container startup). |
| `CACHE_HMAC_SECRET` | *(ephemeral in dev; required in prod)* | Dedicated HMAC-SHA256 secret for PII cache keys (`>= 16` chars in production, must differ from `ADMIN_TOKEN`). |
| `DATABASE_URL` | `postgresql+asyncpg://...` | Async PostgreSQL connection string (`sqlite+aiosqlite` supported for tests/local dev). |
| `REDIS_URL` | `redis://localhost:6379/0` | Redis endpoint for rate limits, budget reservation, revocation, cache, and circuit breaker. |
| `REDIS_FAIL_CLOSED` | `true` | Returns `HTTP 503` on `/v1/*` when Redis is unreachable; never weaken in production. |
| `CLASSIFIER_ENABLED` | `true` | Enables L2 TF-IDF Logistic classifier with mandatory SHA-256 weights checksum verification. |
| `MOCK_PROVIDER_ENABLED` | `true` | Routes to deterministic local mock LLM provider without requiring external API keys. |
| `ENABLE_PROMPT_LOGGING` | `false` | Keeps raw prompts and PII out of logs and audit tables by default. |
| `METRICS_AUTH_REQUIRED` | `true` | Requires Bearer `ADMIN_TOKEN` for Prometheus `/metrics`. |

---

## Security Model & Honest Benchmark Summary

### Security Controls
- Detailed threat model: [THREAT_MODEL.md](THREAT_MODEL.md)
- Control verification matrix: [docs/SECURITY_CONTROL_MATRIX.md](docs/SECURITY_CONTROL_MATRIX.md)
- Responsible disclosure policy: [SECURITY.md](SECURITY.md)

### Injection Detector Evaluation ([benchmarks/scorecard.md](benchmarks/scorecard.md))
Evaluated **strictly once** on the untouched 320-sample independent dataset (`benchmarks/data/independent_test.json`, 160 injections / 160 benign prompts):

| Layer | Precision (95% CI) | Block Recall (95% CI) | Benign FPR (95% CI) | Median Latency |
| :--- | :---: | :---: | :---: | :---: |
| **L1 Heuristics Only** | 100.0% `[82.4%, 100.0%]` | 11.2% `[7.2%, 17.1%]` | 0.0% `[0.0%, 2.3%]` | 0.024 ms |
| **L2 TF-IDF Classifier (`>= 0.60`)** | 93.5% `[87.2%, 96.8%]` | 63.1% `[55.4%, 70.2%]` | 4.4% `[2.1%, 8.8%]` | 0.014 ms |
| **Layered L1 + L2 Block (`>= 0.85`)** | **95.5%** `[87.6%, 98.5%]` | **40.0%** `[32.7%, 47.7%]` | **1.9%** `[0.6%, 5.4%]` | 0.176 ms |

### Known Limitations & Verification Scope
- **Linear Classifier Scope:** Single-turn TF-IDF + regex heuristics miss multi-turn context buildup, unseen non-English scripts (`30.0%` multilingual stress recall), and heavily veiled indirect paraphrases (`40.0%` indirect phrasing stress recall). Never claim 100% prompt-injection immunity.
- **PII Coverage Scope:** Structured patterns validate emails, phones, Aadhaar, PAN, credit cards, and provider tokens; unstructured person names and street addresses are out of scope for regex-only rules.
- **CI vs Local Checks:** Static scans (`ruff`, `mypy`, `bandit`, `gitleaks`, `pip-audit`, `npm audit`), unit/integration tests (SQLite + `fakeredis`), and live Chromium UI tests ran locally. Real Redis 7 multiprocess tests and full Docker Compose + Trivy smoke tests are configured in GitHub Actions (`.github/workflows/ci.yml`).
- **Load Figures:** [loadtest/RESULTS.md](loadtest/RESULTS.md) contains single-worker `fakeredis` ASGI measurements (`estimated/indicative` only) pending multi-worker staging tests.

---

## Hosted Deployment

See [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md), `docker-compose.prod.yml`, and `deploy/Caddyfile` for HTTPS reverse-proxy setup, internal service isolation, resource limits, backups, and a safe read-only mock demo configuration.

---

## Roadmap

- Optional async NER stage for unstructured PII (person names, street addresses) alongside linear regex + checksum validators.
- Multi-turn context window scoring and expanded multilingual prompt-injection evaluation sets.
- Multi-worker staging load benchmarks against real TLS-terminated Docker deployments in [loadtest/RESULTS.md](loadtest/RESULTS.md).

---

## Contributing, Changelog & License

- Release history: [CHANGELOG.md](CHANGELOG.md)
- Contributions welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) and [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- Licensed under the [MIT License](LICENSE).
