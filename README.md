# Integrity Harness (`v2.0.0`)

**Zero-dependency local execution guardrails, cognitive routing, dual-wave Goodhart/RSI verification, sandboxed WaveProof, and 12 unified pure-Python stdlib agent engineering tools.**

- **Single install:** `pip install integrity-harness` (`dependencies = []`, Python `3.10–3.13`, `Apache-2.0`)
- **Backward compatible:** 100% CLI parity with `waveproof --replay --k 10`, `integrity-harness`, `integrity`, `integrity-mcp`, and `integrity-opsec`.
- **Offline out of the box:** `< 2 MB` wheel with `< 4 ms` CPU BM25 cognitive routing (optional signed SHA-256 Model2Vec neural weights via `integrity pull-weights`).

## 20-Second Quickstart

```bash
pip install integrity-harness   # or from source: pip install .
integrity demo                  # 7-layer live offline proof (<2.5s, 0 API keys)
integrity doctor                # Verify ACTIVE Claude Code hook protection
waveproof --replay --k 10       # Byte-exact KV-prefix invariance & drift_receipt.v1
integrity tools                 # List all 12 unified pure-Python tools
```

## Cross-Platform WaveProof OS Sandboxes (`LIVE_PROOF`)

`waveproof` enforces fail-closed isolation (`process_boundary` via `waveproof.boundary_helper` — helpers `call_candidate_json` and `run_candidate_python`; see `examples/process_boundary_example/`):
- **Linux:** `bwrap` (Bubblewrap) or `unshare` + `setpriv`
- **Windows:** `WSL2` (`--sandbox wsl`), `Docker`, or `Podman`
- **macOS:** `Docker` or `Podman` container sandbox
- **No active OS sandbox:** fails closed with verdict `UNVERIFIED` (`passed=False`) without executing untrusted candidate code.

## 7-Layer Architecture & 12 Unified Pure-Python Products

| Layer | Package(s) in `src/` | Role |
|---|---|---|
| **1. Execution Kernel** | `integrity_mcp` | MCP `2025-03-26` (stdio + loopback HTTP), append-only SQLite WAL, Path Jail, `HARD` write-lease checks, CAS patches, monotonic Killswitch |
| **2. Cognitive Router** | `pantheon_router` | `<4 ms` CPU BM25/MMR router (`0 MiB VRAM`), `8,280` clean cards, optional signed SHA-256 Model2Vec asset (`integrity pull-weights`) |
| **3. Hooks & Airlock** | `integrity_hooks`, `integrity_airlock`, `integrity_immune`, `integrity_token_guard` | Hardened Claude/Cursor/Codex hooks (`RunnerFlagSpec`, `-I` isolation, packaged `rules/`), Selective Human Decision Gate, Airlock v2, Token Guard |
| **4. Dual-Wave & Goodhart** | `rsi_gate` | Blind Red-Team dual-wave verification, AST Goodhart test-tampering detector (`integrity goodhart`), `Uroboros T0` |
| **5. Sandboxed WaveProof** | `waveproof` | Stateless K-way worker waves with KV-prefix lock, OS-sandboxed `LIVE_PROOF` (`bwrap`/`unshare`/WSL2/Docker), `drift_receipt.v1` |
| **6. Swarm & Gateway** | `kahn_swarm`, `supreme_arbiter`, `open_mcp_bucket` | Topological Kahn DAG planner, deadlock detector, clean BYO adapters (zero consumer UIA/DOM web-session drivers), self-hosted MCP gateway |
| **7. Observability & Kits** | `integrity_observability`, `integrity_suite`, `xyz_matrix`, `zml1`, `agent_killswitch`, `agent_token_forensics`, `evidence_gate`, `agent_governance_suite`, `swarm_consensus_kit`, `uroboros_audit_kit` | Zero-Echo OPSEC gate, Causal Depth, loopback Deck UI, factorial XYZ Matrix engine, 172-line stdlib ONNX-DAG (`zml1`), and 6 standalone security kits |

## Ecosystem Satellite Repositories (Kept Outside Python Wheel)

To keep `pip install integrity-harness` strictly zero-dependency pure Python (`<2 MB`), non-Python tools, websites, and research datasets remain dedicated satellite repositories:
- [integrityharness.dev (`integrity-landing`)](https://github.com/BlackBadHope/integrity-landing) — Project website & interactive verifier
- [`causal-damper`](https://github.com/BlackBadHope/causal-damper) & [`prburn`](https://github.com/BlackBadHope/prburn) — Zero-dep Node.js PR forensics CLIs
- [`cloud-stateless-worker-waves`](https://github.com/BlackBadHope/cloud-stateless-worker-waves) & [`agentops-10d`](https://github.com/BlackBadHope/agentops-10d) — Research papers & 10-day swarm telemetry dataset

## Non-Goals & OPSEC Boundaries

- **Zero consumer UIA/DOM session scraping:** All consumer browser/UIA drivers are strictly excluded; only official BYO API/CLI adapters and an optional user-installed loopback `chrome-extension/` are included.
- **Fail-closed by default:** Without an active OS sandbox (`bwrap`, `unshare`+`setpriv`, Windows `WSL2`, `Docker`/`Podman`, or macOS container/helper via `process_boundary_example` / `boundary_helper`), `waveproof LIVE_PROOF` returns `UNVERIFIED` (`passed=False`); Zero-Echo OPSEC never echoes raw secret values.
- **Core hook protection:** `integrity hooks install --ide claude` installs isolated `python -I` hooks; run `integrity doctor` to verify `ACTIVE` protection status.
