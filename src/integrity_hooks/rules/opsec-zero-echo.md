# OPSEC Zero-Echo & Local Airlock Policy

1. Never place raw secrets, tokens, API keys, private keys, or customer PII in prompts, CLI arguments, logs, or repository commits.
2. Route untrusted egress through `integrity airlock up` (`127.0.0.1:18940`) for deterministic PII/secret scrubbing.
3. Run `integrity opsec` (Zero-Echo OPSEC scanner) before every push and verify `0` findings.
4. Never push private enterprise/internal topology, credentials, or internal hostnames into shared or distributable repositories.
