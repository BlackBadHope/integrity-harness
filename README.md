# Integrity Harness (`waveproof`)

**Zero-dependency Control & Verification Plane for stateless K-way LLM worker waves and isolated `LIVE_PROOF` patch verification.**

[![PyPI](https://img.shields.io/pypi/v/integrity-harness)](https://pypi.org/project/integrity-harness/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](waveproof/LICENSE)
[![Website](https://img.shields.io/badge/Web-integrityharness.dev-0b0b0c)](https://integrityharness.dev)

> **Live Browser PR Auditor:** Measure real AI-PR slop, 48h hunk-thrash loops, and CI burn with zero login at **[prburn.pages.dev](https://prburn.pages.dev)** ([BlackBadHope/prburn](https://github.com/BlackBadHope/prburn), MIT).

- **Python 3.11+ stdlib only** (`dependencies = []`) — auditable in minutes.
- **Byte-exact KV prefix invariance lock** (`assert len({r.prefix_sha256}) == 1`) for Gemini Context Caching, SGLang RadixAttention, and vLLM Automatic Prefix Caching.
- **Anti-test-tampering `LIVE_PROOF` verifier** emitting SHA-256 `drift_receipt.v1` attestation receipts.
- **Hard pre-call budget guard** (`--max-cost 0.45`) and **3-primitive stdio MCP server** (`waveproof --mcp-stdio`).

## Quickstart

```bash
pip install integrity-harness

# 1. Zero-cost local replay (.00, runs real unittest subprocesses)
waveproof --replay --k 10 --export-receipt receipt.json

# 2. Expose the 3-primitive stdio MCP server (fanout_explore, fdcr_adjudicate, live_proof_verify)
waveproof --mcp-stdio
```

## Repository Layout

- [`waveproof/`](waveproof/) — Python package source, full documentation ([`waveproof/README.md`](waveproof/README.md)), tests, [`SECURITY.md`](waveproof/SECURITY.md), and [`DATA_FLOW.md`](waveproof/DATA_FLOW.md).
- [`ops/`](ops/) — Clean-room OPSEC scanner and release manifest enforced by CI.

## Links

- **Specification & Live Ed25519 Verifier:** [https://integrityharness.dev](https://integrityharness.dev)
- **PyPI Package:** [https://pypi.org/project/integrity-harness/](https://pypi.org/project/integrity-harness/)
- **Companion Systems Paper (v5.1):** [BlackBadHope/cloud-stateless-worker-waves](https://github.com/BlackBadHope/cloud-stateless-worker-waves)
- **AI-Agent PR Forensics CLI:** [BlackBadHope/causal-damper](https://github.com/BlackBadHope/causal-damper)
- **Live Browser AI-PR Slop & CI Burn Auditor:** [prburn.pages.dev](https://prburn.pages.dev) ([BlackBadHope/prburn](https://github.com/BlackBadHope/prburn))
