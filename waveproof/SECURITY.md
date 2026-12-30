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
