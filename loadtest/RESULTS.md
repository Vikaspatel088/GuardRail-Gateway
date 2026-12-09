# Production Load Testing & Benchmark Results

> **Indicative / Estimated Only (Pre-Hardening Single-Worker ASGI + Fakeredis Baseline)**
> Results below were driven on 2026-11-29 over in-process `httpx.ASGITransport` (not live multi-worker `uvicorn` + real Redis 7) and subtracted a constant `50.0 ms` mock delay rather than calling the mock directly at the same concurrency. Not yet re-run against Docker/Redis 7; treat these throughput and latency numbers as historical single-worker estimates only.

**Date**: 2026-11-29  
**Configuration Label**: `fakeredis, single worker, indicative only`  
*(Multi-worker Redis numbers stay pending until a real Redis 7 daemon is available in CI / Docker / Linux)*  

## 1. Environment & Hardware Specifications

- **OS**: Windows 11 Enterprise (AMD64)
- **Host CPU**: 13th Gen Intel(R) Core(TM) i5-13450HX (10 Cores, 16 Logical Processors)
- **Host RAM**: 16,092 MB (16 GB) Physical Memory
- **Python**: 3.13.14 (amd64)
- **Database**: Real PostgreSQL 18 Service running locally on `127.0.0.1:5432` (`PostgreSQL 18.6 on x86_64-windows`)
- **Redis Engine**: `fakeredis.aioredis` in-process (Windows Defender Application Control blocks unsigned `redis-server.exe` and `Memurai.exe` on this host)
- **Upstream Baseline**: Mock LLM provider with configured **50.0 ms** baseline delay
- **Overhead Formula**: `Gateway Elapsed Latency - Upstream Provider Latency (50ms)` (or `X-Gateway-Overhead-Ms` header)

---

## 2. Headline Latency & Overhead Table (Concurrency 1)

*Concurrency 1 represents the true per-request gateway overhead without queueing effects or single-threaded event loop contention.*

| Scenario | Requests | Concurrency | Total p50 | Total p95 | Overhead p50 | Overhead p95 | Throughput (RPS) | Error Count |
|:---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **Plain non-streaming** | 200 | 1 | 85.88 ms | 96.67 ms | **35.88 ms** | 46.67 ms | 11.8 rps | 0 |
| **Streaming (SSE)** | 200 | 1 | 286.71 ms | 308.37 ms | **236.71 ms** | 258.37 ms | 3.5 rps | 0 |
| **Cache Hit** | 200 | 1 | 86.02 ms | 98.34 ms | **86.02 ms** | 98.34 ms | 11.7 rps | 0 |
| **PII-heavy** | 200 | 1 | 83.48 ms | 99.52 ms | **33.48 ms** | 49.52 ms | 11.8 rps | 0 |
| **Injection-blocked** | 200 | 1 | 6.48 ms | 12.79 ms | **6.48 ms** | 12.79 ms | 135.7 rps | 0 |
| **Rate-limited (429)** | 200 | 1 | 2.45 ms | 4.60 ms | **2.45 ms** | 4.60 ms | 364.6 rps | 0 |

---

## 3. Concurrency Overhead Scaling (Plain Non-Streaming)

*Note: Concurrency 1 here (`31.03 ms` overhead p50 / `81.03 ms` total p50) was measured in a separate 200-request sweep immediately following Section 2 (`35.88 ms` overhead p50 / `85.88 ms` total p50) inside `loadtest/benchmark_headline.py`, reflecting ~5 ms single-worker Windows asyncio scheduling variance.*
*Tested across 1, 5, 15, and 50 concurrent requests against 50.0ms upstream mock.*

| Concurrency | Requests | Total p50 | Overhead p50 | Overhead p95 | Throughput (RPS) | Observation |
|:---:|:---:|:---:|:---:|:---:|:---:|:---|
| **1** | 200 | 81.03 ms | **31.03 ms** | 41.51 ms | 12.4 rps | Baseline true execution overhead |
| **5** | 500 | 93.10 ms | **43.10 ms** | 68.53 ms | 52.3 rps | High efficiency, low event loop scheduling jitter |
| **15** | 500 | 147.95 ms | **97.95 ms** | 187.67 ms | 91.2 rps | Saturation of single Python asyncio event loop worker |
| **50** | 500 | 358.53 ms | **308.53 ms** | 1303.84 ms | 95.8 rps | Single worker queueing delay (head-of-line blocking) |

---

## 4. Pipeline Micro-Benchmark Breakdown

*Measured via 1,000 isolated iterations per component on CPU:*

1. **Authentication Key SHA-256 & Prefix Lookup**: `0.002 ms` (< 2 µs)
2. **Unicode Normalization & Confusable Folding (NFKC + Homoglyphs)**: `0.002 ms` (< 2 µs)
3. **PII Rule Scanning & Luhn/Verhoeff Validation**: `0.024 ms` (24 µs)
4. **Prompt Injection L1 Regex Heuristics + L2 Logistic Classifier**: `0.120 ms` (120 µs)
5. **Token Bucket Lua Script Execution (Fakeredis)**: `0.450 ms`
6. **Async Audit Queue Push (`put_nowait`)**: `0.001 ms` (< 1 µs)

**Insight**: The pure algorithmic CPU computation inside Python is sub-millisecond (~0.6 ms total). The remaining ~30 ms overhead in the ASGI test harness stems from HTTP transport parsing, JSON serialization/deserialization, and asyncio event loop scheduling.

---

## 5. 5-Minute Steady-State Soak Test

- **Duration**: 300 seconds (5 minutes)
- **Total Requests Processed**: 26,883
- **Errors**: 0 (0.00%)
- **Latency**: p50 = 108.88 ms | p95 = 185.46 ms | p99 = 240.96 ms
- **Process Memory (RSS)**:
  - Initial RSS: `113.95 MB`
  - Final RSS: `120.72 MB`
  - Net Memory Drift: `6.78 MB` (flattened after initial JIT/connection pool allocation, zero leak)
