#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

PYTHON_BIN="$REPO_ROOT/.venv/bin/python"
if [ ! -x "$PYTHON_BIN" ]; then
  PYTHON_BIN="$(command -v python3 || command -v python)"
fi

if [ -z "${ADMIN_TOKEN:-}" ]; then
  ADMIN_TOKEN="gr_dev_$("$PYTHON_BIN" -c 'import secrets; print(secrets.token_hex(24))')"
  export ADMIN_TOKEN
  echo "[dev] Generated ephemeral session ADMIN_TOKEN: $ADMIN_TOKEN"
fi

if [ -z "${CACHE_HMAC_SECRET:-}" ]; then
  CACHE_HMAC_SECRET="$("$PYTHON_BIN" -c 'import secrets; print(secrets.token_hex(32))')"
  export CACHE_HMAC_SECRET
fi

if ! "$PYTHON_BIN" -c "import socket; s = socket.create_connection(('127.0.0.1', 6379), 0.4); s.close()" >/dev/null 2>&1; then
  if [ -z "${REDIS_FAIL_CLOSED:-}" ]; then
    echo "[warn] Redis not reachable on 127.0.0.1:6379. Setting REDIS_FAIL_CLOSED=false for local exploration only." >&2
    echo "[warn] Use Docker Compose for full Redis rate limiting, caching, and fail-closed security." >&2
    export REDIS_FAIL_CLOSED=false
  fi
fi

if [ -z "${DATABASE_URL:-}" ]; then
  if ! "$PYTHON_BIN" -c "import socket; s = socket.create_connection(('127.0.0.1', 5432), 0.4); s.close()" >/dev/null 2>&1; then
    echo "[dev] PostgreSQL not reachable on 127.0.0.1:5432; using local SQLite (guardrail_dev.db)."
    export DATABASE_URL="sqlite+aiosqlite:///./guardrail_dev.db"
  fi
fi

export GATEWAY_HOST="${GATEWAY_HOST:-127.0.0.1}"
export GATEWAY_PORT="${GATEWAY_PORT:-8080}"
export MOCK_PROVIDER_ENABLED="${MOCK_PROVIDER_ENABLED:-true}"

echo ""
echo "Starting GuardRail Gateway:"
echo "  Dashboard UI : http://127.0.0.1:3000"
echo "  Gateway API  : http://127.0.0.1:8080"
echo ""

"$PYTHON_BIN" -m uvicorn gateway.main:app --host 127.0.0.1 --port 8080 &
BACKEND_PID=$!
trap 'kill "$BACKEND_PID" 2>/dev/null || true' EXIT INT TERM

npm --prefix dashboard run dev -- --host 127.0.0.1 --port 3000
