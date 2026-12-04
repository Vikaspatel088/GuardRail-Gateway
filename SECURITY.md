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

- **Constant-Time Auth**: API key comparison uses `secrets.compare_digest` to prevent timing attacks.
- **Fail-Closed by Default**: When Redis or upstream security detectors fail, requests are rejected with 503 Service Unavailable.
- **No Plaintext Secret Persistence**: PII restoration mappings exist strictly in ephemeral request memory. API keys are salted and SHA-256 hashed.
- **Bounded Resources**: Scan limits, regex length caps, decode caps (10 KB), and bounded async audit queues (5,000 items) protect against memory exhaustion and ReDoS.
