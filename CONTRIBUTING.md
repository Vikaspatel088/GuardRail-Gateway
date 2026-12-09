# Contributing to GuardRail Gateway

Thank you for contributing to GuardRail Gateway! We welcome bug reports, security hardening fixes, documentation improvements, and well-tested features.

## Development Setup

1. Clone your fork and work on a feature branch:
   ```bash
   git clone https://github.com/Vikaspatel088/GuardRail-Gateway.git
   cd GuardRail-Gateway
   git checkout -b fix/your-topic
   ```
2. Set up the Python 3.12+ virtual environment and dashboard dependencies:
   ```bash
   python -m venv .venv
   # Linux/macOS:
   source .venv/bin/activate
   # Windows PowerShell:
   .venv\Scripts\Activate.ps1

   pip install -r requirements.txt -r requirements-dev.txt
   cd dashboard && npm install && cd ..
   ```
3. Run the local stack with one command:
   - Windows PowerShell: `.\scripts\dev.ps1`
   - Linux / macOS: `./scripts/dev.sh`

## Required Quality & Security Checks

Before submitting a pull request, run the full local gate:

```bash
# Python lint, formatting, strict typing, and SAST
ruff check gateway tests
ruff format --check gateway tests
mypy gateway
bandit -r gateway -f txt

# Python unit, integration, and security regression tests
pytest tests -v --ignore=tests/integration/test_auth_cache_multiprocess.py -m "not benchmark"

# Dashboard TypeScript, Vitest, and production build
cd dashboard && npx tsc --noEmit && npm test -- --run && npm run build
```

If you have Redis 7 running locally, also run the zero-skip multiprocess Redis verification:

```bash
pytest tests/integration/test_auth_cache_multiprocess.py -v -rs
```

## Security & Classifier Rules

- **Never commit secrets or `.env` files.** Keep real credentials out of tests, logs, fixtures, and screenshots.
- **Preserve fail-closed defaults.** Never weaken `REDIS_FAIL_CLOSED=true`, SHA-256 classifier checksum verification, `hmac.compare_digest` key comparison, or PII isolation boundaries.
- **Do not tune or retrain on independent benchmark data.** `benchmarks/data/independent_test.json` and `benchmarks/data/evasion_test.json` are strictly held-out evaluation suites.
- **Never report unverified numbers.** Any claim about detection rates, throughput, or container tests must map directly to reproducible script or CI output.

## Reporting Security Vulnerabilities

Please do **not** open public GitHub issues for undisclosed vulnerabilities. Follow [SECURITY.md](SECURITY.md) for responsible disclosure.
