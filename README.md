# GuardRail Gateway

An OpenAI-compatible security reverse proxy and LLM governance gateway featuring layered prompt injection defense, PII redaction with request-scoped streaming restoration, atomic Redis token-bucket rate limiting, monthly spend budgets, tenant-isolated post-redaction caching, and an operations dashboard.

## Architecture Overview

```text
Client (OpenAI SDK / HTTP)
   │  Authorization: Bearer gr_live_...
   ▼
GuardRail Gateway (FastAPI + Pure ASGI Security Middleware)
   ├─ Body size cap (Content-Length + chunked streams -> HTTP 413) & Request timeout (HTTP 504)
   ├─ Auth & bounded key cache (SHA-256 hash + hmac.compare_digest + Redis revocation)
   ├─ Atomic Redis Lua token bucket & monthly SpendMonthly reservation/reconciliation
   ├─ PII Engine (NFKD/NFKC + Verhoeff Aadhaar + Luhn card + PAN + Email/Phone + Secrets)
   ├─ Layered Injection Defense (L1 Heuristics + fail-closed TF-IDF Logistic Classifier)
   ├─ Post-Redaction Cache (Canonical slots + keyed HMAC-SHA256 of redacted PII in Redis)
   ├─ Resilient Provider Router (Retries, exponential backoff, Redis circuit breaker, header filter)
   └─ Streaming / Non-Streaming Response & Independent Per-Choice / Tool-Call PII Restoration
```

## Key Security & Engineering Guarantees

- **Authentication & Secrets:** Client keys (`gr_live_...`) are stored exclusively as SHA-256 hashes and verified with constant-time `hmac.compare_digest`. Admin tokens are kept strictly in React memory (`Authorization: Bearer <ADMIN_TOKEN>`) and rejected if supplied in query parameters on `/admin/feed`. Log records scrub secret patterns in both messages and `record.args`.
- **Fail-Closed Classifier Integrity:** L2 classifier weights are SHA-256 verified at engine initialization across all environments (`development`, `testing`, `production`).
- **Placeholder Forgery Defense & Isolation:** Per-request cryptographic salts (`secrets.token_hex(4)`) isolate placeholder mappings per request and across multi-choice (`n > 1`) and `tool_calls[].function.arguments` SSE streams.
- **Canonical PII Cache Isolation:** Raw PII is never written to Redis keys or cached responses. Cache keys hash canonicalized placeholders plus a keyed HMAC-SHA256 digest of original PII values scoped per API `key_id`, while skipping `tools`, `tool_choice`, `n > 1`, `temperature > 0`, and incomplete streams.

## Quickstart (Local Development)

### Prerequisites
- Python 3.12+ (developed/tested on Python 3.13 host; CI/Docker pin Python 3.12)
- Node.js 20+ (for the React + Vite operations dashboard)
- PostgreSQL 16+ & Redis 7+ (unit/integration tests fall back to SQLite + `fakeredis` when Redis is unavailable locally)

### 1. Backend Setup
```bash
cp .env.example .env
# Set ADMIN_TOKEN in .env (e.g. openssl rand -hex 32)
python -m venv .venv
source .venv/bin/activate  # Windows: .venv\Scripts\activate
pip install -r requirements.txt
uvicorn gateway.main:app --host 127.0.0.1 --port 8080 --reload
```
*(By default `Settings.gateway_host` binds `127.0.0.1`; container deployments set `GATEWAY_HOST=0.0.0.0` explicitly in `docker-compose.yml` / `Dockerfile`.)*

### 2. Dashboard Setup
```bash
cd dashboard
npm install
npm run dev
```

### 3. Docker Compose Stack
```bash
export ADMIN_TOKEN="$(openssl rand -hex 32)"
docker compose up -d --build
```
- Gateway API: `http://localhost:8080` (`/health`, `/ready`, `/v1/chat/completions`, `/admin/*`)
- Operations Dashboard: `http://localhost:3000` (unprivileged Nginx on container port `8080`, internal bridge network to Postgres & Redis)

## Verification Status & Limitations

| Category | Status | Scope & Notes |
| :--- | :--- | :--- |
| **Static Analysis & Security Scans** | **Locally Verified** | `ruff check`, `ruff format --check`, `mypy`, `bandit -r gateway`, `gitleaks`, `pip-audit`, and `npm audit --omit=dev` |
| **Backend Unit & Integration Tests** | **Locally Verified (SQLite + `fakeredis`)** | Full `pytest` suite including P0/P1/P2 hardening regressions and streaming contract checks |
| **Dashboard Build & Tests** | **Locally Verified** | `vitest`, `tsc --noEmit`, and Vite production build |
| **Real Redis 7 & Multi-Worker Tests** | **Configured in CI (`test-python-312`), Not Run Locally** | `tests/integration/test_auth_cache_multiprocess.py` skips locally when Redis daemon is offline; CI asserts zero skips |
| **Docker Compose & Trivy Container Scans** | **Configured in CI (`docker-compose-smoke`), Not Run Locally** | Verifies non-root UIDs, `read_only` rootfs, `cap_drop: ALL`, Nginx SPA fallback, SSE `/v1/chat/completions` proxy, and Trivy scans |
| **Load & Cache Latency Figures** | **Estimated / Indicative Only** | Measured in single-worker `fakeredis` ASGI harness ([loadtest/RESULTS.md](loadtest/RESULTS.md)) and in-process `fakeredis` ([benchmarks/scorecard.md](benchmarks/scorecard.md)) |
| **Known Detection Limitations** | **Documented** | Regex PII does not detect unstructured names/addresses; independent single-turn injection block recall is 40.0% (`95.5%` precision, `1.9%` benign FPR) at block threshold `0.85` (`63.1%` L2 recall at `0.60`), with cognitive framing, non-English scripts, and multi-turn attacks out of linear detector scope |

## Commands & References

- **Backend Tests:** `pytest tests -v -m "not benchmark" --cov=gateway --cov-report=term-missing`
- **Dashboard Tests & Build:** `cd dashboard && npx tsc --noEmit && npm test -- --run && npm run build`
- **Lint & Typecheck:** `ruff check gateway tests && ruff format --check gateway tests && mypy gateway && bandit -r gateway -f txt`
- **Benchmarks & Threat Analysis:** See [benchmarks/scorecard.md](benchmarks/scorecard.md), [THREAT_MODEL.md](THREAT_MODEL.md), [SECURITY.md](SECURITY.md), and [docs/API_CONTRACT.md](docs/API_CONTRACT.md).
