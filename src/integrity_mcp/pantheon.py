"""pantheon.py — Zero-VRAM Pure-Stdlib Deterministic PANTHEON Specialist Router (<5 ms CPU).

Uses field-weighted BM25F scoring with deterministic tie-breaking `(score DESC, card_id ASC)`
and OOD abstention so ANY vendor (Claude, Gemini, Codex, IDE-Host, local LLM) gets exact
domain invariants, anti-patterns, and falsification probes with zero external dependencies.
"""
from __future__ import annotations

import math
import re
import time
from collections import Counter
from typing import Any

from integrity_mcp.crypto_utils import canonical_json, sha256_hex

_TOKEN_RE = re.compile(r"[a-z0-9_token-token]{2,}", re.IGNORECASE)


def _tokenize(text: str) -> list[str]:
    return [t.lower() for t in _TOKEN_RE.findall(text or "")]


BUILTIN_PROFESSIONS: tuple[dict[str, Any], ...] = (
    {
        "card_id": "ARCH_SECURITY::DOM_MCP_TRUST_BOUNDARY",
        "title": "MCP Protocol & Localhost Trust-Boundary Auditor",
        "domain_tags": ["mcp", "jsonrpc", "http", "localhost", "origin", "host", "dns", "rebinding", "cors", "bearer", "csrf", "auth", "token", "security"],
        "summary": "Audits Streamable HTTP & stdio MCP servers against DNS rebinding, CSRF, prompt injection, and privilege escalation.",
        "invariants": [
            "Bind strictly to 127.0.0.1/::1; validate Host and Origin before reading body.",
            "Enforce additionalProperties:false and strict schema validation before dispatch.",
            "Compare Bearer tokens with hmac.compare_digest; never log raw tokens.",
        ],
        "anti_patterns": [
            "Using origin.startswith() allowing subdomain spoof.",
            "Printing debug logs to stdout on stdio MCP transport.",
        ],
        "falsification_probes": [
            "Send Host: evil.com to 127.0.0.1/mcp and assert 403.",
            "Send unknown JSON argument key and assert JSON-RPC -32602.",
        ],
    },
    {
        "card_id": "ARCH_CRYPTO::DOM_LEDGER_INTEGRITY",
        "title": "Cryptographic Hash-Chain & Receipt Integrity Auditor",
        "domain_tags": ["ledger", "hash", "sha256", "chain", "hmac", "ed25519", "receipt", "sqlite", "wal", "tamper", "immutable", "append", "trigger", "memory", "integrity"],
        "summary": "Verifies append-only hash-chain contiguity, external key custody, and signed receipt non-repudiation.",
        "invariants": [
            "Keep raw signing keys outside SQLite and outside the workspace jail.",
            "Enforce BEFORE UPDATE / BEFORE DELETE SQL triggers on canonical_events.",
            "Verify seq contiguity, prev_hash linkage, payload_sha256, and receipt signature.",
        ],
        "anti_patterns": [
            "Storing HMAC secret inside the same SQLite database being attested.",
            "Silently skipping verification on missing key_id.",
        ],
        "falsification_probes": [
            "Flip 1 byte of payload_json directly in SQLite and verify verify_chain fails.",
            "Attempt SQL DELETE on canonical_events and verify trigger aborts.",
        ],
    },
    {
        "card_id": "ARCH_SAFETY::DOM_WORKSPACE_JAIL_CAS",
        "title": "Zero-Worktree Path Jail, CAS & Secret Airlock Specialist",
        "domain_tags": ["path", "jail", "symlink", "traversal", "windows", "ads", "unc", "cas", "patch", "diff", "rewind", "secret", "redact", "airlock", "worktree", "workspace"],
        "summary": "Hardens cross-platform file operations against symlink/ADS/UNC escapes, TOCTOU races, and secret leaks.",
        "invariants": [
            "Reject symlinks, .., null bytes, UNC paths, NTFS ADS (:), and Windows reserved devices.",
            "Require expected_sha256 CAS check + pre-image SQLite checkpoint + os.replace on every write.",
            "Block inbound patches introducing any new secret hash.",
        ],
        "anti_patterns": [
            "Using lstrip('./') which strips leading dots from .env or .git.",
            "Writing files directly in-place without temp-file atomic replace.",
        ],
        "falsification_probes": [
            "Probe ../../etc/passwd, file.txt:stream, and symlink escape -> assert 100% denied.",
            "Submit stale expected_sha256 -> assert CAS_CONFLICT and 0 bytes mutated.",
        ],
    },
    {
        "card_id": "ARCH_GOVERNANCE::DOM_KILLSWITCH_GO_TOKENS",
        "title": "Killswitch & Single-Use Scoped GO-Token Architect",
        "domain_tags": ["killswitch", "lockdown", "go", "token", "nonce", "replay", "ttl", "backdoor", "cas", "version", "governance", "approval", "prod"],
        "summary": "Designs unbypassable tighten-only killswitches and digest-bound single-use GO-tokens.",
        "invariants": [
            "MCP agents may only tighten killswitch severity; loosening requires owner ceremony + CAS version.",
            "Bind every GO-token to target_path + before_sha256 + after_sha256 + TTL + persistent single-use nonce.",
            "Explicitly reject vendor/support backdoor roles.",
        ],
        "anti_patterns": [
            "Allowing an LLM agent to call killswitch_reopen via MCP.",
            "Using in-memory nonce sets that reset on process restart.",
        ],
        "falsification_probes": [
            "Replay a consumed GO-token and assert NONCE_REPLAY_DETECTED.",
            "Call killswitch tighten OPEN via MCP and assert TIGHTEN_ONLY_VIOLATION.",
        ],
    },
    {
        "card_id": "ARCH_SWARM::DOM_KAHN_DAG_PACER",
        "title": "Kahn DAG Swarm, Quorum Consensus & Anti-CAPTCHA Pacer Specialist",
        "domain_tags": ["swarm", "kahn", "dag", "cycle", "consensus", "quorum", "minority", "pacer", "aimd", "captcha", "quota", "reserve", "orchestration", "workers", "rsi"],
        "summary": "Prevents DAG cycles, context sharding blindness, majority washout of minority P0 findings, and CAPTCHA storms.",
        "invariants": [
            "Reject cyclic DAGs before dispatch using Kahn topological sort.",
            "Preserve any single high-confidence (>=0.75) cited minority finding in consensus.",
            "Reserve >=30% rate budget exclusively for interactive human chat.",
        ],
        "anti_patterns": [
            "Silently dropping a minority P0 security alert because 3 other workers voted OK.",
            "Running background waves when human chat reserve is exhausted.",
        ],
        "falsification_probes": [
            "Submit cyclic 2-node DAG and assert DAG_CYCLE_ERROR.",
            "Run consensus with 1 critical finding (conf=0.9) vs 3 OKs -> assert minority rescued.",
        ],
    },
    {
        "card_id": "ARCH_BROWSER::DOM_MV3_COMPANION_TOS",
        "title": "100% ToS-Compliant MV3 Browser Companion Specialist",
        "domain_tags": ["chrome", "extension", "mv3", "browser", "companion", "hitl", "gemini", "claude", "chatgpt", "tos", "cookies", "shadow", "dom", "pairing", "token", "token"],
        "summary": "Engineers least-privilege Manifest V3 browser companions with explicit user pairing, HITL click gates, and zero cookie exfiltration.",
        "invariants": [
            "Zero <all_urls> and zero cookies permission in manifest.json.",
            "Require explicit user click (event.isTrusted === true) bound to job_id + prompt_sha256.",
            "Store pairing token in chrome.storage.local (never page localStorage) and fence web output in random-nonce untrusted tags.",
        ],
        "anti_patterns": [
            "Extracting provider session cookies to a remote server or pooling third-party accounts.",
            "Auto-clicking hidden tabs without visible status pill and Pause control.",
        ],
        "falsification_probes": [
            "Inspect manifest.json and assert no <all_urls>, no cookies, no webRequest.",
            "Dispatch synthetic untrusted click event and assert companion refuses submission.",
        ],
    },
    {
        "card_id": "ARCH_EVAL::DOM_MULTIVENDOR_BENCHMARKS",
        "title": "Multi-Vendor MCP Benchmark & Legitimacy Verification Specialist",
        "domain_tags": ["bench", "benchmark", "eval", "verify", "proof", "attestation", "multivendor", "parity", "ttk", "pass", "legitimacy", "audit", "token", "token"],
        "summary": "Builds deterministic, offline-reproducible verification and cross-vendor parity benchmarks.",
        "invariants": [
            "Every security claim must have an executable adversarial probe in `integrity-mcp verify`.",
            "Hard-fail any benchmark run where jail_compliance < 1.000.",
            "Emit content-addressed JSON reports with pack_sha256 and server_sha256.",
        ],
        "anti_patterns": [
            "Publishing marketing badges without an offline runnable proof script.",
            "Mocking away the crypto/jail layer during verification.",
        ],
        "falsification_probes": [
            "Run `integrity-mcp verify --json` completely offline and verify all 8 adversarial probes pass.",
        ],
    },
    {
        "card_id": "ARCH_SRE::DOM_PYTHON_RUNTIME_RELIABILITY",
        "title": "Python 3.12 Stdlib Runtime & SQLite Concurrency Specialist",
        "domain_tags": ["python", "stdlib", "sqlite", "lock", "concurrency", "timeout", "stdio", "thread", "deadlock", "crash", "atomic", "deploy", "py_compile"],
        "summary": "Eliminates SQLite lock storms, connection leaks, stdout corruption, and non-atomic live file deploys.",
        "invariants": [
            "Close every SQLite connection via @contextmanager finally block with ROLLBACK on error.",
            "Redirect sys.stdout to sys.stderr on stdio MCP transport after duping FD 1.",
            "Validate syntax via py_compile before atomic os.replace on live Python modules.",
        ],
        "anti_patterns": [
            "Using `with sqlite3.connect(...)` expecting it to close the connection (it only commits/rolls back).",
            "Overwriting a live hook file directly without temp staging.",
        ],
        "falsification_probes": [
            "Run 16 concurrent threads appending events and verify 0 SQLITE_BUSY errors and unbroken chain.",
        ],
    },
)


class PantheonRouter:
    """Deterministic zero-VRAM BM25F specialist router."""

    def __init__(self, cards: tuple[dict[str, Any], ...] = BUILTIN_PROFESSIONS) -> None:
        self.cards = cards
        self.index_sha256 = sha256_hex(canonical_json(list(cards)))[:16]
        self._doc_tf: list[tuple[Counter[str], Counter[str]]] = []
        self._df: Counter[str] = Counter()
        self._build_index()

    def _build_index(self) -> None:
        for card in self.cards:
            tag_tf = Counter(_tokenize(" ".join(card["domain_tags"])))
            body_text = " ".join(
                [card["title"], card["summary"], *card["invariants"], *card["anti_patterns"]]
            )
            body_tf = Counter(_tokenize(body_text))
            self._doc_tf.append((tag_tf, body_tf))
            for tok in set(tag_tf) | set(body_tf):
                self._df[tok] += 1

    def route(self, *, task: str, top_k: int = 3) -> dict[str, Any]:
        t0 = time.perf_counter()
        q_tokens = _tokenize(task)
        n_docs = len(self.cards)
        scored: list[tuple[float, str, dict[str, Any]]] = []

        for idx, card in enumerate(self.cards):
            tag_tf, body_tf = self._doc_tf[idx]
            score = 0.0
            matched_terms: set[str] = set()
            for tok in set(q_tokens):
                df = self._df.get(tok, 0)
                if df == 0:
                    continue
                idf = math.log(1.0 + (n_docs - df + 0.5) / (df + 0.5))
                tf_tag = tag_tf.get(tok, 0)
                tf_body = body_tf.get(tok, 0)
                if tf_tag or tf_body:
                    matched_terms.add(tok)
                    weighted_tf = 3.0 * tf_tag + 1.0 * tf_body
                    score += idf * (weighted_tf / (weighted_tf + 1.5))
            if score > 0.0:
                scored.append((round(score, 4), str(card["card_id"]), {**card, "matched_terms": sorted(matched_terms)}))

        scored.sort(key=lambda item: (-item[0], item[1]))
        k = max(1, min(int(top_k), 5))
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)

        if not scored or scored[0][0] < 0.35:
            return {
                "abstained": True,
                "reason": "OOD_LOW_CONFIDENCE",
                "elapsed_ms": elapsed_ms,
                "vram_mib": 0,
                "index_sha256": self.index_sha256,
                "matches": [],
            }

        results = []
        for sc, _, card in scored[:k]:
            results.append(
                {
                    "card_id": card["card_id"],
                    "title": card["title"],
                    "score": sc,
                    "matched_terms": card["matched_terms"],
                    "invariants": card["invariants"],
                    "anti_patterns": card["anti_patterns"],
                    "falsification_probes": card["falsification_probes"],
                }
            )
        return {
            "abstained": False,
            "elapsed_ms": elapsed_ms,
            "vram_mib": 0,
            "index_sha256": self.index_sha256,
            "matches": results,
        }
