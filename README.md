# Integrity Harness (`waveproof`)

**Zero-dependency Control & Verification Plane for stateless K-way LLM worker waves and isolated `LIVE_PROOF` patch verification.**

[![PyPI](https://img.shields.io/pypi/v/integrity-harness)](https://pypi.org/project/integrity-harness/)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](waveproof/LICENSE)
[![Website](https://img.shields.io/badge/Web-integrityharness.dev-0b0b0c)](https://integrityharness.dev)

> **Live Browser PR Auditor:** Measure real AI-PR slop, 48h hunk-thrash loops, and CI burn with zero login at **[prburn.pages.dev](https://prburn.pages.dev)** ([BlackBadHope/prburn](https://github.com/BlackBadHope/prburn), MIT).

- **Python 3.11+ stdlib only** (`dependencies = []`) — auditable in minutes.
- **Byte-exact KV prefix invariance lock** (`assert len({r.prefix_sha256}) == 1`) for Gemini Context Caching, SGLang RadixAttention, and vLLM Automatic Prefix Caching.
- **Anti-test-tampering `LIVE_PROOF` verifier** emitting `drift_receipt.v1` receipts: keyless `sha256-checksum` (`unattested` integrity checksum by default) or keyed HMAC-SHA256 (`attested` receipt when `WAVEPROOF_RECEIPT_HMAC_KEY` or `LiveProofVerifier(hmac_key=...)` is configured).
- **Hard pre-call budget guard** (`--max-cost 0.45`) and **stdio MCP server** (`waveproof --mcp-stdio`, exposing `fanout_explore`, `fdcr_adjudicate`, and sandbox-gated `live_proof_verify`).

## Quickstart

```bash
pip install integrity-harness

# 1. Zero-cost local replay ($0.00; trusted PASS requires a Linux OS sandbox: bwrap or unshare+setpriv)
waveproof --replay --k 10 --export-receipt receipt.json

# 2. Expose the stdio MCP server (fanout_explore, fdcr_adjudicate; live_proof_verify only when OS-sandboxed)
waveproof --mcp-stdio
```

- **OS sandbox fail-closed behavior (Linux / Windows / macOS):**
  - **Linux:** Native `bwrap` (bubblewrap) or Linux `unshare`+`setpriv` namespaces are auto-detected for trusted `PASS` (`verification_mode="process_boundary"`).
  - **Windows:** Enable a trusted Linux OS sandbox via **WSL2** (`waveproof --replay --sandbox wsl` or `WAVEPROOF_ENABLE_WSL_SANDBOX=1`) or a hardened OCI container (**Docker** / **Podman** via `--sandbox docker` / `--sandbox podman` or `WAVEPROOF_ENABLE_CONTAINER_SANDBOX=1`).
  - **macOS:** Enable a hardened OCI container (**Docker** or **Podman** via `--sandbox docker` / `--sandbox podman` or `WAVEPROOF_ENABLE_CONTAINER_SANDBOX=1`).
  - Without an active OS sandbox (default on Windows/macOS unless opted in), `LiveProofVerifier` intentionally fails closed with `UNVERIFIED` (`passed=False`, non-zero CLI exit) **without executing untrusted code**.
- **Process-boundary tests (`waveproof.boundary_helper`):** Ordinary `unittest` tests that `import` candidate modules can only receive `self_reported` (`passed=False`). Use `call_candidate_json(...)` or `run_candidate_python(...)` from `waveproof.boundary_helper` to invoke candidate code across an OS process boundary and earn trusted `PASS`. See the runnable example in [`examples/process_boundary_example/`](examples/process_boundary_example/).
- **MCP `live_proof_verify` gating:** `waveproof --mcp-stdio` exposes `live_proof_verify` **only** when an OS sandbox is available. On unsandboxed hosts, `live_proof_verify` is omitted from `tools/list` and direct calls fail closed with `UNVERIFIED` (JSON-RPC error `-32001`).
- See [`waveproof/SECURITY.md`](waveproof/SECURITY.md) for the full threat model, verdict matrix (`PASS`, `self_reported`, `FAIL`, `UNVERIFIED`), and receipt integrity verification (`verify_receipt_checksum`, `verify_receipt_attestation`, `verify_receipt_integrity`).

## Repository Layout

- [`waveproof/`](waveproof/) — Python package source, full documentation ([`waveproof/README.md`](waveproof/README.md)), tests, [`SECURITY.md`](waveproof/SECURITY.md), and [`DATA_FLOW.md`](waveproof/DATA_FLOW.md).
- [`ops/`](ops/) — Clean-room OPSEC scanner and release manifest enforced by CI.

## Links

- **Website & Specification:** [https://integrityharness.dev](https://integrityharness.dev)
- **PyPI Package:** [https://pypi.org/project/integrity-harness/](https://pypi.org/project/integrity-harness/)
- **Companion Systems Paper (v5.1):** [BlackBadHope/cloud-stateless-worker-waves](https://github.com/BlackBadHope/cloud-stateless-worker-waves)
- **AI-Agent PR Forensics CLI:** [BlackBadHope/causal-damper](https://github.com/BlackBadHope/causal-damper)
- **Live Browser AI-PR Slop & CI Burn Auditor:** [prburn.pages.dev](https://prburn.pages.dev) ([BlackBadHope/prburn](https://github.com/BlackBadHope/prburn))
