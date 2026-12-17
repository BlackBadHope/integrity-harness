# Data Flow & Privacy

- **`--replay` mode:** 100% offline. Zero network calls. Zero telemetry.
- **Live BYOK mode:** Sends only the explicit `CanonicalPrefix` and role `suffix_prompt` directly to the provider API endpoint selected by your local environment variable (`GEMINI_API_KEY`, `OPENAI_API_KEY`, or `ANTHROPIC_API_KEY`).
- **No phone-home:** `integrity-harness` contains zero analytics, zero telemetry beacons, and zero third-party proxy servers.
