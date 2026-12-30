# Integrity Harness (`waveproof`) v1.0.2

**Zero-dependency Control & Verification Plane for stateless K-way LLM worker waves and isolated `LIVE_PROOF` patch verification.**

- **Python 3.11+ stdlib only** (`dependencies = []`) — auditable in minutes.
- **Byte-exact KV prefix invariance lock** (`assert len({r.prefix_sha256}) == 1`) for Gemini Context Caching, SGLang RadixAttention, and vLLM Automatic Prefix Caching.
- **Anti-test-tampering `LIVE_PROOF` verifier** emitting `drift_receipt.v1` receipts: keyless `sha256-checksum` (`attestation_status="unattested"` integrity checksum by default), or keyed HMAC-SHA256 (`attestation_status="attested"`) when `WAVEPROOF_RECEIPT_HMAC_KEY` or `LiveProofVerifier(hmac_key=...)` is configured.
- **Hard pre-call budget guard** (`--max-cost 0.45`; MCP server session cap configurable via `WAVEPROOF_MCP_MAX_COST_USD`).

## 60-Second Quickstart

### 1. Zero-Cost Replay (`$0.00` — runs isolated `unittest` subprocesses)

```bash
pip install -e .
waveproof --replay --k 10 --export-receipt receipt.json
```

> **OS Sandbox Requirement (Linux / Windows / macOS — Fail-Closed):**
> - **Linux:** Auto-detects native `bwrap` or `unshare`+`setpriv` for trusted `PASS`.
> - **Windows:** Run inside **WSL2** (`waveproof --replay --sandbox wsl` or `WAVEPROOF_ENABLE_WSL_SANDBOX=1`) or a hardened OCI container (**Docker** / **Podman** via `--sandbox docker` / `--sandbox podman` or `WAVEPROOF_ENABLE_CONTAINER_SANDBOX=1`).
> - **macOS:** Run inside a hardened OCI container (**Docker** or **Podman** via `--sandbox docker` / `--sandbox podman` or `WAVEPROOF_ENABLE_CONTAINER_SANDBOX=1`).
> - Without an active OS sandbox (default on Windows/macOS unless opted in), `LiveProofVerifier` fails closed with verdict `UNVERIFIED` (`passed=False`, non-zero exit code) **without executing untrusted code**.
>
> **Writing `process_boundary` tests:** Tests that `import` candidate modules can only yield `self_reported`. Use `call_candidate_json` / `run_candidate_python` from `waveproof.boundary_helper` — see the runnable example in [`../examples/process_boundary_example/`](../examples/process_boundary_example/).

### 2. Live BYOK Run (Gemini / OpenAI / Anthropic)

```bash
export GEMINI_API_KEY="your-key"
waveproof --provider auto --k 10 --max-cost 0.45
```

### 3. Minimal Stdio MCP Server (`stdio`)

```bash
waveproof --mcp-stdio
```

Exposes `fanout_explore` and `fdcr_adjudicate`, plus `live_proof_verify` **only when a Linux OS sandbox (`bwrap` or `unshare`+`setpriv`) is available**. On unsandboxed hosts, `live_proof_verify` is omitted from `tools/list` and direct calls fail closed with `UNVERIFIED` (JSON-RPC error `-32001`).

## Architecture

- `wave_kernel.py`: K-way stateless read-only fan-out, byte-exact `CanonicalPrefix` lock, header-only BYOK provider calls (`gemini`, `openai`, `anthropic`) with secret redaction, and `BudgetGuard` with per-model pricing.
- `controller.py`: Deterministic FSM routing `LOC` / `SEC` tasks to stateless waves (with FDCR majority-vote patch adjudication) and `COUP` cross-file tasks to bounded stateful loops.
- `live_proof.py`: Linux OS-sandboxed verification (`bwrap` or `unshare`+`setpriv` namespaces with dropped capabilities, `PR_SET_DUMPABLE=0`, no network, read-only `/tests_ro`, and kernel rlimits), case-insensitive frozen test-suite & shadowing defenses, strict verdicts (`process_boundary` -> trusted `PASS` only inside an OS sandbox; `in_process` -> `self_reported`, never promoted to `PASS`; `FAIL`; fail-closed `UNVERIFIED` without an OS sandbox), and `drift_receipt.v1` integrity (`sha256-checksum` `unattested` by default; keyed HMAC-SHA256 `attested` via `WAVEPROOF_RECEIPT_HMAC_KEY` / `hmac_key`). See [`SECURITY.md`](SECURITY.md) for the complete threat model and verdict matrix.
- `benchmark.py`: Built-in synthetic `mini_kv_service` (`LOC-1`, `SEC-1`, `COUP-1`) using `process_boundary` test harnesses.
- `cli.py`: `waveproof` / `integrity-harness` CLI (`--replay`, BYOK providers, `--export-receipt`, and `--mcp-stdio` JSON-RPC 2.0 server).

## Security, Privacy, License & Support

- **Security & Threat Model:** OS sandbox boundaries, `PASS` / `self_reported` / `FAIL` / `UNVERIFIED` verdicts, and receipt verification (see [`SECURITY.md`](SECURITY.md)).
- **Data Flow & Privacy:** Offline replay and BYOK egress scope (see [`DATA_FLOW.md`](DATA_FLOW.md)).
- **License:** Apache-2.0 (see `LICENSE` and `NOTICE`).
- **Website:** [integrityharness.dev](https://integrityharness.dev)
- **Support:** Single-maintainer reference implementation (see `SUPPORT.md`).
