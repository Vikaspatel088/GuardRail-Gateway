<#
.SYNOPSIS
    Starts GuardRail Gateway (FastAPI backend on 127.0.0.1:8080) and the React Dashboard (Vite on 127.0.0.1:3000).
.DESCRIPTION
    Checks local PostgreSQL/Redis availability. When Redis is unavailable on Windows without Docker,
    logs a clear warning and temporarily enables local mock/dev mode (REDIS_FAIL_CLOSED=false) in the
    child shell only so you can explore the dashboard and mock LLM proxy locally.
#>
$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..")
Set-Location $RepoRoot

$PythonExe = Join-Path $RepoRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $PythonExe)) {
    $PythonExe = "python"
}

if (-not $env:ADMIN_TOKEN) {
    $bytes = New-Object byte[] 24
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $env:ADMIN_TOKEN = "gr_dev_" + ([System.BitConverter]::ToString($bytes) -replace "-", "").ToLowerInvariant()
    Write-Host "[dev] Generated ephemeral session ADMIN_TOKEN: $env:ADMIN_TOKEN" -ForegroundColor Cyan
}

if (-not $env:CACHE_HMAC_SECRET) {
    $hmacBytes = New-Object byte[] 32
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($hmacBytes)
    $env:CACHE_HMAC_SECRET = [System.BitConverter]::ToString($hmacBytes) -replace "-", "" | ForEach-Object { $_.ToLowerInvariant() }
}

# Check Redis availability on 127.0.0.1:6379
$redisClient = New-Object System.Net.Sockets.TcpClient
try {
    $ar = $redisClient.BeginConnect("127.0.0.1", 6379, $null, $null)
    $redisOk = $ar.AsyncWaitHandle.WaitOne(400) -and $redisClient.Connected
} catch {
    $redisOk = $false
} finally {
    $redisClient.Close()
}

if (-not $redisOk -and -not $env:REDIS_FAIL_CLOSED) {
    Write-Warning "Redis not reachable on 127.0.0.1:6379. Setting REDIS_FAIL_CLOSED=false for this dev session so /v1/chat/completions mock routing works locally."
    Write-Warning "For full Redis rate limiting, caching, and fail-closed verification, use Docker Compose or Linux/CI Redis 7."
    $env:REDIS_FAIL_CLOSED = "false"
}

# Check PostgreSQL availability on 127.0.0.1:5432 if DATABASE_URL isn't explicitly overridden
if (-not $env:DATABASE_URL) {
    $pgClient = New-Object System.Net.Sockets.TcpClient
    try {
        $pgAr = $pgClient.BeginConnect("127.0.0.1", 5432, $null, $null)
        $pgOk = $pgAr.AsyncWaitHandle.WaitOne(400) -and $pgClient.Connected
    } catch {
        $pgOk = $false
    } finally {
        $pgClient.Close()
    }
    if (-not $pgOk) {
        Write-Host "[dev] PostgreSQL not reachable on 127.0.0.1:5432; using local SQLite (guardrail_dev.db)." -ForegroundColor Yellow
        $env:DATABASE_URL = "sqlite+aiosqlite:///./guardrail_dev.db"
    }
}

$env:GATEWAY_HOST = "127.0.0.1"
$env:GATEWAY_PORT = "8080"
if (-not $env:MOCK_PROVIDER_ENABLED) {
    $env:MOCK_PROVIDER_ENABLED = "true"
}

Write-Host ""
Write-Host "Starting GuardRail Gateway:" -ForegroundColor Green
Write-Host "  Dashboard UI : http://127.0.0.1:3000" -ForegroundColor White
Write-Host "  Gateway API  : http://127.0.0.1:8080" -ForegroundColor White
Write-Host "  Press Ctrl+C to stop both processes." -ForegroundColor DarkGray
Write-Host ""

$backendProc = Start-Process -FilePath $PythonExe -ArgumentList "-m", "uvicorn", "gateway.main:app", "--host", "127.0.0.1", "--port", "8080" -NoNewWindow -PassThru
try {
    npm --prefix dashboard run dev -- --host 127.0.0.1 --port 3000
} finally {
    if ($backendProc -and -not $backendProc.HasExited) {
        Stop-Process -Id $backendProc.Id -Force -ErrorAction SilentlyContinue
        Write-Host "[dev] Stopped GuardRail Gateway backend." -ForegroundColor DarkGray
    }
}
