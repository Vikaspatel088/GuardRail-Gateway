# Screenshot Manifest & Capture Documentation

This document outlines the visual verification captures for all 5 dashboard views:

1. **Overview Dashboard** (`docs/screenshots/01_overview_dark.png` & `docs/screenshots/01_overview_light.png`)
   - Visualizing real-time request volume, block rates, cost savings, p95 overhead metric cards, and per-key budget progress bars.

2. **Live Traffic Telemetry Feed** (`docs/screenshots/02_live_traffic_dark.png` & `docs/screenshots/02_live_traffic_light.png`)
   - Real-time SSE stream table with status badges (`ALLOW`, `BLOCKED`, `CACHED`, `RATE_LIMITED`), stream pause/resume controls, and telemetry inspector drawer.

3. **Security Playground** (`docs/screenshots/03_playground_dark.png` & `docs/screenshots/03_playground_light.png`)
   - Side-by-side prompt analysis: Sanitized upstream payload with `[TYPE_N_SALT]` tokens alongside the composite injection verdict card with rule matches and confidence scores.

4. **Policy Engine Configuration** (`docs/screenshots/04_policy_dark.png` & `docs/screenshots/04_policy_light.png`)
   - Per-key PII strategy selectors, injection defense toggles, and streaming placeholder reconstruction settings.

5. **API Key Management** (`docs/screenshots/05_keys_dark.png` & `docs/screenshots/05_keys_light.png`)
   - Key provisioning modal with show-once plaintext reveal, revoke actions, and rate limit/monthly budget allocations.

---

## 20-Second Verification Capture Script (Playground + Live Traffic)

To record the 20-second demonstration video/GIF with Playwright and ffmpeg:

```bash
# 1. Start gateway and dashboard
docker compose up -d

# 2. Run Playwright capture script
npx playwright test e2e/record_demo.spec.ts --headed

# 3. Convert WebM recording to high-quality GIF
ffmpeg -i test-results/demo_recording.webm -vf "fps=10,scale=1280:-1:flags=lanczos,split[s0][s1];[s0]palettegen[p];[s1][p]paletteuse" docs/screenshots/guardrail_demo.gif
```
