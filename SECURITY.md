# Security Policy & Threat Model (`integrity-harness` v2.0.0)

## WaveProof LIVE_PROOF Verdict Matrix & OS Sandbox Boundary

| Mode / Sandbox | Verdict | `passed` | Meaning |
|---|---|---|---|
| `process_boundary` + active OS sandbox (`bwrap`, `unshare`, `WSL2`, `Docker`, `Podman`) | `PASS` / `FAIL` | `True` / `False` | Trusted isolated verification via `waveproof.boundary_helper` (`examples/process_boundary_example/`) |
| `in_process` + active OS sandbox | `self_reported` / `FAIL` | `False` | Candidate shares test process; never elevated to trusted `PASS` |
| No active OS sandbox (Windows without WSL2/Docker, macOS without Docker/Podman) | `UNVERIFIED` | `False` | Fail-closed; untrusted candidate code is never executed |

# Security Policy & Threat Model

## Threat Model

Integrity Monorepo Core is designed to protect developers against:
1. **Accidental agent mistakes**: destructive shell commands (`rm -rf /`, `find / -delete`, `git push --force origin main`, `Remove-Item -Recurse -Force C:\`), accidental overwrites of IDE/CI/hook configuration (`.claude/`, `.github/workflows/`, `integrity_hooks/`) via any shell command, output flag, or positional output argument (`sort -o`, `uniq in out`, `tree -o`, `git diff --output=`, `ruff --output-file`, `pytest --junitxml`), writes to shell RC/profiles or OS system directories or outside project `cwd`, and accidental secret exposure in tool outputs, git patch history, or diffs.
2. **Accidentally executed untrusted instructions**: prompt-injected commands that try to exfiltrate or search local credential files (`.env`, `.ssh/*`, `id_rsa*`, `.npmrc`, `.netrc`, `credentials*`, dotfile/bracket globs, broad recursive `grep`, `rg -uu`, `git log -p --all`), invoke pager/preprocessor code-exec flags (`git grep -O`, `rg --pre`, `sort --compress-program`), or silently bypass hook checks (`--no-verify`).
3. **Localhost DNS-rebinding & cross-origin browser requests** against local HTTP endpoints (`integrity mcp http`, `integrity airlock up`), defended via strict `127.0.0.1` loopback binding, `Host` header validation (`403`), `X-Forwarded-For` rejection (`403`), and constant-time Bearer token verification (`401`).

## Non-Goals

Integrity Monorepo Core does **NOT** protect against:
- **An intentionally hostile agent running with the same OS user privileges.** Any process running as the same OS user can edit `~/.claude/settings.json`, spawn arbitrary binaries outside Claude Code's hook boundary, or read files accessible to that OS user. Defense against a deliberately adversarial agent requires an **OS-level sandbox, container, VM, or separate OS user** with restricted filesystem permissions.
- **Kernel or OS compromise**, compromised Python interpreter binaries, or malicious third-party packages already installed in the same environment.
- **Cloud-side API safety** or remote repository branch protection rules (enable GitHub branch protection in addition to local hooks).

## Known Bypasses & Security Boundaries

1. **`go-mint` Keyring Boundary (`G6`):** `integrity mcp go-mint` requires an interactive TTY, prints the unified diff, and waits for typed confirmation before minting a single-use HMAC-SHA256 `IGOT1.` token. However, because the HMAC keyring file (`ExternalKeyring`) lives on the same OS user's disk (outside the workspace jail), a hostile process running as the same OS user could read that keyfile directly and forge a token. True cryptographic separation requires an external hardware/agent-isolated signer or a separate OS user.
2. **Indirect or Obfuscated Shell Execution:** Recursive allowlist-first shell inspection (`shell_parser.py` + `policy.py`) denies direct/wrapped destructive, secret-read, and hook-tamper invocations and escalates any unparseable, redirected, substituted, or non-allowlisted command (such as `eval`, `base64 -d | sh`, `powershell -EncodedCommand`, or opaque scripts) to `ask`, but cannot statically verify what an already-allowlisted binary or compiled executable does once invoked outside the hook boundary.
3. **Non-Claude IDEs:** Only `--ide claude` is currently supported and tested against an official hook configuration schema. Other IDEs are intentionally rejected until verified against official specs and acceptance tests.
4. **Windows 8.3 Short Names on Unmounted/Non-NTFS Volumes:** `PathJail` normalizes trailing dots/spaces per segment, expands existing 8.3 short paths via Win32 `GetLongPathNameW`, and blocks known protected 8.3 stem patterns (`GIT~1`, `ENV~1`, etc.), but OS-level NTFS 8.3 name creation should also be disabled where feasible (`fsutil 8dot3name`).

## Reporting a Vulnerability

If you discover a bypass within our stated threat model (Path Jail, hook policy tokenization, secret detection, SQLite append-only ledger, or loopback HTTP guards), please report it privately to the repository maintainer with a minimal reproducible test case. Every confirmed bypass is added as a failing test first before patching.


---

# Security Policy

## Reporting a Vulnerability

Please do not open public GitHub issues for security vulnerabilities.
Report vulnerabilities privately via the contact channel listed on `https://integrityharness.dev/audit` with reproduction steps and impact assessment.

## Threat Model & Verification Verdicts

Any process that imports untrusted candidate patch code (`verification_mode="in_process"`) shares memory, `sys.modules`, and test-runner state with that untrusted code. An adversarial patch can monkey-patch `unittest.TestCase.assertEqual`, mutate `TestResult`, intercept `TestCase.run`, or terminate the interpreter early (`os._exit(0)`), and therefore **cannot** produce a trustworthy pass verdict from inside the same process.

`LiveProofVerifier` enforces four explicit verdicts:

| Verdict | `passed` | Meaning |
| --- | --- | --- |
| `PASS` | `True` | **Trusted pass.** Issued **only** when (1) an active OS sandbox (`bwrap` or Linux `unshare` namespaces + rlimits) isolated execution, (2) `verification_mode="process_boundary"` kept the test runner isolated from candidate code so tests invoked the candidate only across an OS process boundary without importing candidate modules, (3) all baseline tests completed with zero skips/failures/errors, (4) pre-run and post-run hashes of all frozen test/config files matched, and (5) no monkey-patching or boundary violation occurred. |
| `self_reported` | `False` | Ordinary single-process `unittest` (`verification_mode="in_process"`) completed inside the sandbox without detected tampering or failures. Because the test runner imported untrusted patch code into its own process, the result is **never** promoted to trusted `PASS`. |
| `FAIL` | `False` | Verification failed due to failing/errored/skipped/missing tests, early exit (`os._exit`, `sys.exit`, signal, crash), resource limit breach, timeout, boundary violation, module shadowing, path escape, or test-suite tampering. |
| `UNVERIFIED` | `False` | No OS sandbox backend is available on the host (for example, Windows without a Linux container/sandbox). `LiveProofVerifier` fails closed and **does not execute** untrusted candidate code; MCP `live_proof_verify` is disabled. |

## Security Boundaries

- **OS Sandbox Isolation:** Untrusted patches execute inside an OS sandbox (`bubblewrap`, Linux `unshare`+`setpriv` namespaces, Windows **WSL2** delegating to Linux `unshare`+`setpriv`, or hardened **Docker** / **Podman** containers with `--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges --pids-limit --memory --cpus`) with no network access, read-only host filesystem, writable temporary `/work` only, and enforced `RLIMIT_CPU`, `RLIMIT_AS`, `RLIMIT_NPROC`, and `RLIMIT_FSIZE` limits. Host root (`uid=0`) drops to unprivileged `nobody` (`65534`) before entering the sandbox so kernel process limits remain enforced. On Windows and macOS without opt-in WSL2/container sandboxing, verification fails closed to `UNVERIFIED`.
- **Process Boundary (`process_boundary`):** Trusted test files are mounted read-only outside `/work`, candidate code is excluded from `sys.path`, an import guard rejects any direct import of candidate modules, and the test runner emits a stdin-nonce-authenticated completion report that the child candidate process cannot forge.
- **Frozen Test Suite & Shadowing Defense:** All files under `tests/` (any extension, binary, or symlink), `conftest.py`, test/project configs, and Python stdlib / test-harness module names are frozen case-insensitively and verified before and after execution.
- **Receipt Integrity:** Keyless receipts carry a `sha256-checksum` (`attestation_status="unattested"`). Cryptographic `attested` status requires HMAC-SHA256 with a server-held key; forged receipts without the key are rejected.
