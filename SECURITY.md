# Security Policy & Vulnerability Reporting

## Supported Versions

Only the latest release branch of GuardRail Gateway receives active security updates and vulnerability patches.

| Version | Supported          |
| ------- | ------------------ |
| 0.1.x   | :white_check_mark: |
| < 0.1.0 | :x:                |

---

## Reporting a Vulnerability

We prioritize the security of GuardRail Gateway and treat all potential vulnerabilities with urgency.

If you believe you have discovered a security vulnerability in GuardRail Gateway (such as an auth bypass, token leakage, timing oracle, ReDoS vulnerability, or injection evasion bypass), **please do not open a public GitHub issue.**

### Coordinated Disclosure Process:
1. **Email Report**: Send your findings directly to the project security maintainers at:
   `security@guardrailgateway.local` (or via private GitHub Vulnerability Reporting on the repository).
2. **Include in Report**:
   - Exact description of the issue and potential security impact.
   - Minimal reproducible test script or curl commands showing request and response headers.
   - Operating system and Python version.
   - Suggested remediation or patch if available.
3. **Acknowledgment & Timeline**:
   - Initial triage confirmation within **48 hours**.
   - Security advisory and patch release targeted within **14 calendar days** for high/critical findings.
   - Credit in the release notes upon coordinated disclosure.

---

## Security Model & Hardening Highlights

- **Constant-Time Auth**: API key hashes and admin/metrics bearer tokens are compared using `hmac.compare_digest` to prevent timing side-channel attacks.
- **Fail-Closed by Default**: When Redis is unreachable (`REDIS_FAIL_CLOSED=true`) or when L2 classifier weight checksum verification fails, requests/startup fail closed rather than silently bypassing guardrails.
- **No Plaintext Secret Persistence**: PII restoration mappings and per-request salts exist strictly in ephemeral request memory. High-entropy API keys (`gr_live_...`) are stored only as SHA-256 digests (`key_hash`) alongside non-secret prefixes.
- **Log & Upstream Header Scrubbing**: `LogRedactionFilter` scrubs credential patterns in both log messages and `record.args`; `filter_upstream_headers` strips inbound `Authorization`, `Cookie`, and gateway key headers while forwarding only an explicit safe allowlist (`accept`, `accept-encoding`, `content-type`, `traceparent`, `tracestate`, `user-agent`, `x-request-id`) to upstream providers.
- **Bounded Resources**: Pure ASGI middleware enforces body byte caps (`MAX_REQUEST_BODY_BYTES`) on both `Content-Length` and streamed chunked requests (`HTTP 413`), request timeouts (`REQUEST_TIMEOUT_SECONDS` -> `HTTP 504`), regex scan caps (`64,000` chars), decode caps (`10 KB`), and bounded async audit queues (`5,000` items).

---

## Verification Boundary & Known Limitations

- **Locally Verified**: Static analysis (`ruff`, `mypy`, `bandit`), secret & dependency scans (`gitleaks`, `pip-audit`, `npm audit --omit=dev`), SQLite + `fakeredis` backend tests, P0/P1/P2 regression tests, and dashboard Vitest/TypeScript/Vite build.
- **Configured in CI (Not Executed Locally)**: Real Redis 7 multiprocess cache/revocation/concurrency tests (`tests/integration/test_auth_cache_multiprocess.py`), Docker Compose non-root/read-only/SPA/SSE smoke tests, and Trivy image vulnerability scans (Docker and Redis 7 are unavailable on the Windows host).
- **Known Limitations**: Regex PII detection does not cover unstructured human names or postal addresses. Prompt injection blocking (`>= 0.85`) achieves 40.0% recall (95.5% precision, 1.9% benign FPR) on the 320-sample independent single-turn suite (`63.1%` recall at the L2 `>= 0.60` flag threshold); unseen multilingual scripts, zero-keyword cognitive metaphors, and multi-turn stealth attacks remain outside detector scope without an external LLM judge.
