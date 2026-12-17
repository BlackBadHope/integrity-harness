# Integrity Harness (`waveproof`) v1.0.0

**Zero-dependency Control & Verification Plane for stateless K-way LLM worker waves and isolated `LIVE_PROOF` patch verification.**

- **Python 3.11+ stdlib only** (`dependencies = []`) — auditable in 10 minutes.
- **Byte-exact KV prefix invariance lock** (`assert len({r.prefix_sha256}) == 1`) for Gemini Context Caching, SGLang RadixAttention, and vLLM Automatic Prefix Caching.
- **Anti-test-tampering `LIVE_PROOF` verifier** emitting cryptographically signed `drift_receipt.v1` SHA-256 receipts.
- **Hard pre-call budget guard** (`--max-cost 0.45`, typical live A+B run `$0.04–$0.12`).

## 60-Second Quickstart

### 1. Zero-Cost Replay (`$0.00`, ~2 seconds — runs REAL `unittest` subprocesses)

```bash
pip install -e .
waveproof --replay --k 10 --export-receipt receipt.json
```

### 2. Live BYOK Run (Gemini / OpenAI / Anthropic)

```bash
export GEMINI_API_KEY="your-key"
waveproof --provider auto --k 10 --max-cost 0.45
```

### 3. Minimal 3-Primitive MCP Server (`stdio`)

```bash
waveproof --mcp-stdio
```

Exposes `fanout_explore`, `fdcr_adjudicate`, and `live_proof_verify`.

## Architecture

```
Engines [Gemini / SGLang / vLLM]
   └── Agents [CLI / SWE-agent / Agentless]
          └── Control & Verification Plane [HybridController + CanonicalPrefix + LIVE_PROOF]
```

- `wave_kernel.py`: K-way stateless read-only fan-out + byte-exact `CanonicalPrefix` lock + `BudgetGuard`.
- `controller.py`: Deterministic FSM routing `LOC` / `SEC` tasks to stateless waves and `COUP` cross-file tasks to bounded stateful loops.
- `live_proof.py`: Isolated `TemporaryDirectory` + protected test-suite SHA-256 verification + `drift_receipt.v1`.
- `benchmark.py`: Built-in synthetic `mini_kv_service` (`LOC-1`, `SEC-1`, `COUP-1`).

## License & Support

- **License:** Apache-2.0 (see `LICENSE` and `NOTICE`).
- **Website:** [integrityharness.dev](https://integrityharness.dev)
- **Support:** Single-maintainer reference implementation (see `SUPPORT.md`).
