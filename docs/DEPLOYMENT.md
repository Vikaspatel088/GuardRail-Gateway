# GuardRail Gateway — Hosted Deployment & Operations Plan

This guide covers self-hosted production deployment using Docker Compose with automatic HTTPS via Caddy, private database/Redis networking, backup/restore procedures, and an optional safe read-only mock demo configuration.

> **Important:** The static dashboard SPA relies on `/admin/*` and `/v1/*` FastAPI endpoints, Redis 7, and PostgreSQL 16. It cannot run standalone on static hosts such as GitHub Pages.

---

## 1. Architecture Topology

```text
Internet (HTTPS :443)
   │
   ▼
Caddy Reverse Proxy (guardrail-caddy) ── TLS termination + HSTS + SSE flush_interval -1
   │  (guardrail-net internal bridge)
   ▼
Unprivileged Nginx + React SPA (guardrail-dashboard, UID 101, read-only rootfs)
   ├─ Static UI (/overview, /traffic, etc.)
   └─ Reverse proxy /v1/* & /admin/* ──► FastAPI Gateway (guardrail-gateway, UID 10001, read-only rootfs)
                                              ├─ PostgreSQL 16 (guardrail-postgres, private network only)
                                              └─ Redis 7 (guardrail-redis, private network only)
```

---

## 2. Production Checklist Before Launch

1. **Generate Strong Secrets** (never commit to Git):
   ```bash
   export ADMIN_TOKEN="$(openssl rand -hex 32)"
   export CACHE_HMAC_SECRET="$(openssl rand -hex 32)"
   export POSTGRES_PASSWORD="$(openssl rand -hex 24)"
   export GUARDRAIL_DOMAIN="gateway.your-domain.example"
   export ALLOWED_ORIGINS='["https://gateway.your-domain.example"]'
   ```
   > **Port Isolation:** `docker-compose.prod.yml` uses `ports: !reset []` on `gateway` and `dashboard` so Compose v2 unpublishes host ports `8080` and `3000`. All public traffic enters exclusively through Caddy (`80`/`443`).
   > **Rotating `CACHE_HMAC_SECRET`:** `CACHE_HMAC_SECRET` must remain distinct from `ADMIN_TOKEN`. Because Redis cache keys incorporate keyed HMAC-SHA256 digests of redacted PII values, rotating `CACHE_HMAC_SECRET` and restarting workers cleanly namespaces subsequent cache writes—prior entries safely cache-miss and expire automatically via `CACHE_TTL_SECONDS` without leaking across tenants or secrets.
2. **Select Upstream Mode**:
   - Real upstream LLM: set `MOCK_PROVIDER_ENABLED=false` and pass `UPSTREAM_OPENAI_API_KEY` via your host environment or secret store.
   - Safe offline / demo mode: keep `MOCK_PROVIDER_ENABLED=true` and leave `UPSTREAM_OPENAI_API_KEY` empty.
3. **Firewall / Host Network**:
   - Expose **only** ports `80/tcp` and `443/tcp` on the public interface.
   - Neither `postgres` (`5432`) nor `redis` (`6379`) publishes host ports in `docker-compose.yml` or `docker-compose.prod.yml`.
4. **Restrict Admin & Metrics Access**:
   - Protect `/admin/*` and `/metrics` behind VPN / IP allowlists at Caddy or your cloud security group whenever possible, even though Bearer auth (`ADMIN_TOKEN`) is always enforced.

---

## 3. Launch Command

```bash
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build
```

Verify container health and probes:

```bash
docker compose -f docker-compose.yml -f docker-compose.prod.yml ps
curl --fail https://${GUARDRAIL_DOMAIN}/healthz
docker exec guardrail-gateway curl --fail http://localhost:8080/ready
```

---

## 4. Safe Public Read-Only Mock Demo Option (No External LLM Cost)

If you want to host a sandbox showcase without exposing real provider billing or arbitrary upstream requests:

- Keep `MOCK_PROVIDER_ENABLED=true` and leave `UPSTREAM_OPENAI_API_KEY=""` (so external upstream requests are impossible).
- Keep `ENABLE_PROMPT_LOGGING=false` so no prompt text or PII is written to logs or tables.
- Provision a single low-quota demo API key (`rate_limit_rpm=20`, `burst=5`, `monthly_budget_usd=1.0`) for sample `/v1/chat/completions` curl walkthroughs, and do **not** publish `ADMIN_TOKEN` publicly.
- Restrict `/admin/*` to maintainer VPN/IP ranges, or place a static frontend screenshot tour on public documentation while keeping the live console authenticated.

---

## 5. Backup & Recovery

### PostgreSQL Backup
```bash
docker exec guardrail-postgres \
  pg_dump -U "${POSTGRES_USER:-postgres}" "${POSTGRES_DB:-guardrail_gateway}" \
  | gzip > "guardrail-pg-$(date +%F).sql.gz"
```

### PostgreSQL Restore
```bash
gunzip -c guardrail-pg-YYYY-MM-DD.sql.gz \
  | docker exec -i guardrail-postgres psql -U "${POSTGRES_USER:-postgres}" "${POSTGRES_DB:-guardrail_gateway}"
```

### Redis State Recovery
- Redis holds ephemeral rate-limit buckets, monthly budget caches (rehydrated automatically from PostgreSQL `SpendMonthly` on cache miss), revoked key markers, and post-redaction cache entries.
- Restoring `redisdata` preserves hot cache/rate-limit buckets; flushing Redis simply cold-starts budgets from PostgreSQL durable totals.

---

## 6. Pre-Staging Verification Pending Cloud Approval

Do not provision paid VMs, domains, or managed databases without maintainer/user approval. Once a Linux staging host with Docker Engine and DNS pointing to `GUARDRAIL_DOMAIN` is approved:

1. Validate `docker compose -f docker-compose.yml -f docker-compose.prod.yml config`.
2. Run TLS issuance check and verify `/ready` returns HTTP `200`.
3. Run multi-worker load test against TLS endpoint and record real host p50/p95/p99 latency and error rate in [loadtest/RESULTS.md](../loadtest/RESULTS.md).
