# Integrity Monorepo Core — Architecture

> Note: This document describes **only** the packages shipped in the narrowed `main` core release. Archived experimental components (`v1.0.0-beta.4`) live on branch `full-stack-lab`.

## Core Packages (`src/`)

1. **`integrity_hooks`** — Autonomous Claude Code hook engine & installer
   - `claude_hook.py`: In-process CLI invoked directly from Claude Code `settings.json` in isolated mode (`"<python>" -I -m integrity_hooks.claude_hook --event <Event>`, with `--user` site-packages support). Reads UTF-8 JSON on stdin; exits `2` on any malformed payload or uncaught internal error in `PreToolUse`. Never emits `"allow"`.
   - `shell_parser.py`: Recursive POSIX & PowerShell command parser splitting unquoted newlines, extracting `$(...)`/backtick substitutions, tracking I/O redirections, unescaping PowerShell backticks, and unwrapping wrappers (`sudo`, `env`, `nohup`, `timeout`, ...) and subshells (`bash -c`, `sh -c`, `cmd /c`, `pwsh -Command`).
   - `policy.py`: Single deterministic allowlist-first decision pipeline (`normalize_claude_event` -> `parse_shell_command` -> `POLICY_RULES` -> `format_claude_response`). Covers `Bash`, `PowerShell`, `Read`, `Edit`, `Write`, `MultiEdit`, `NotebookEdit`, `Grep`, and `Glob`. Returns `"deny"`, `"ask"`, or `"none"`. Integrates context ceiling thermostat checks (`integrity_token_guard`).
   - `installer.py`: Idempotent, atomic installer writing official Claude Code `settings.json` structure (`matcher` + nested `hooks` array, valid events only, `-I` isolated launch), preserving foreign hooks, installing packaged `rules/*.md` via `importlib.resources`, and restoring the original file byte-for-byte on `--uninstall`.
   - `decision_gate.py`: Selective local-vs-protected escalation helper unified with `integrity_hooks.policy`.
   - `rules/`: Portable markdown rule files packaged inside the wheel (`AGENTS.md`, `opsec-zero-echo.md`).

2. **`integrity_mcp`** — Local MCP `2025-03-26` execution kernel
   - `server.py` & `http_transport.py`: Dual-transport server (`stdio` with FD-1 isolation, and loopback-only Streamable HTTP with `Host`/`Origin` DNS-rebinding checks and constant-time Bearer auth).
   - `workspace.py`: Cross-platform `PathJail` (rejects `..`, symlinks, null bytes, UNC paths, NTFS ADS, Windows reserved devices, trailing dots/spaces per segment, Windows 8.3 short names, and protected credential/VCS paths) + `SafeWorkspace` CAS atomic patching with SQLite pre-image checkpoints and 1-click rewind.
   - `crypto_utils.py`: Single unified `SECRET_PATTERNS` detector shared with `integrity_airlock`, SHA-256 helpers, untrusted taint fencing, and file-backed `ExternalKeyring`.
   - `governance.py`: 4-level tighten-only Killswitch (`OPEN < READ_ONLY < LOCKDOWN < KILL`), single-use scoped `IGOT1.` GO-tokens with replay protection, evidence cache, and tool forensics.
   - `memory.py`: Append-only SQLite WAL hash-chained event ledger with `BEFORE UPDATE` / `BEFORE DELETE` SQL triggers and cross-vendor claim contradiction tracking.
   - `cli.py`: CLI entrypoints including interactive TTY `go-mint` (`run_go_mint_ceremony`).
   - `verify.py` & `bench.py`: 9-probe offline self-proof and cross-vendor parity benchmark.

3. **`integrity_airlock`** — Local PII & Secret Airlock
   - `__init__.py`: `LocalAirlock` sharing `integrity_mcp.crypto_utils.SECRET_PATTERNS` for irreversible secret hard-drop alongside reversible non-secret PII placeholders.
   - `http_proxy.py`: Loopback-only HTTP scrubbing proxy (`127.0.0.1`) validating `Host` headers (`403`) and requiring Bearer authentication on all `POST` requests (`401`).

4. **`integrity_immune` & `integrity_token_guard`**
   - `integrity_immune`: Thin compatibility facade backed directly by `integrity_hooks.policy.POLICY_RULES`.
   - `integrity_token_guard`: Context ceiling thermostat (`evaluate_context_ceiling`) and 24-hour TTL validator (`is_override_within_ttl`).

5. **`integrity_suite`** — Thin Unified CLI
   - `cli.py`: `integrity` command wiring `hooks install`, `doctor`, `demo`, `verify`, `mcp`, `airlock up`, and `status`.
   - `doctor.py`: Runs the exact installed Claude Code `PreToolUse` command from `settings.json` across benign, destructive, and malformed probes.
   - `demo.py`: Offline proof exercising `integrity_mcp.verify`, the installed Claude Code hook subprocess path, `LocalAirlock`, and `integrity_token_guard`.

## Hook Data Flow

```mermaid
flowchart LR
    CC["Claude Code"] -->|stdin JSON| Hook["integrity_hooks.claude_hook"]
    Hook --> Norm["normalize_claude_event (strict types)"]
    Norm --> Tok["POSIX shlex / PowerShell tokenizer"]
    Tok --> Pol["POLICY_RULES (deny / ask / none)"]
    Pol -->|"deny / ask JSON (exit 0) or empty (exit 0)"| CC
    Hook -->|"malformed JSON / internal error -> exit 2"| CC
```
