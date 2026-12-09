## Summary
Briefly describe what this PR fixes or adds and link any related issue.

## Security & Privacy Checklist
- [ ] No API keys, `ADMIN_TOKEN`, `.env` files, or raw PII included in code, tests, logs, or screenshots
- [ ] Existing fail-closed behavior (`REDIS_FAIL_CLOSED`, SHA-256 classifier checksum verification, constant-time auth) is preserved
- [ ] Held-out evaluation suites (`benchmarks/data/independent_test.json`, `evasion_test.json`) were NOT used for tuning or threshold fitting
- [ ] All test/benchmark numbers cited come directly from observed tool/CI output

## Verification Performed
- [ ] `ruff check gateway tests && ruff format --check gateway tests`
- [ ] `mypy gateway`
- [ ] `bandit -r gateway -f txt`
- [ ] Python test suite (`pytest tests -v ...`)
- [ ] Real-Redis multiprocess tests (`pytest tests/integration/test_auth_cache_multiprocess.py -v -rs`) — specify `CI` or `Local`
- [ ] Dashboard checks (`npx tsc --noEmit && npm test -- --run && npm run build`)
- [ ] Docker Compose / Trivy verification — specify `CI` or `Local`
