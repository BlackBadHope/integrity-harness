# Security Policy

## Reporting a Vulnerability

Please do not open public GitHub issues for security vulnerabilities.
Report vulnerabilities privately via the contact channel listed on `https://integrityharness.dev/audit` with reproduction steps and impact assessment.

## Security Boundaries

- `waveproof` executes candidate test suites inside isolated temporary directories using the host Python interpreter.
- Never run untrusted third-party patches outside a container or VM sandbox.
- `LIVE_PROOF` enforces pre/post SHA-256 verification on protected test files to detect test tampering.
