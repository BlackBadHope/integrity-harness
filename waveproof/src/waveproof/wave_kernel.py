"""Stateless K-way read-only fan-out kernel with byte-exact KV prefix invariance lock."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
import hashlib
import json
import os
import threading
import time
import urllib.error
import urllib.request
from typing import Callable, Sequence


class PrefixInvarianceError(RuntimeError):
    """Raised when a stateless wave attempts to dispatch heterogeneous prefixes."""


class BudgetExceededError(RuntimeError):
    """Raised when an API call would exceed the hard pre-call USD cost cap."""


@dataclass(frozen=True)
class CanonicalPrefix:
    """Immutable, byte-normalized shared prompt prefix for 100% KV-cache reuse."""
    text: str
    prefix_sha256: str

    @classmethod
    def from_text(cls, raw_text: str) -> "CanonicalPrefix":
        normalized = raw_text.replace("\r\n", "\n").strip() + "\n"
        digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()
        return cls(text=normalized, prefix_sha256=digest)


@dataclass(frozen=True)
class WaveRequest:
    role_id: str
    prefix: CanonicalPrefix
    suffix_prompt: str

    @property
    def prefix_sha256(self) -> str:
        return self.prefix.prefix_sha256


@dataclass(frozen=True)
class WaveResult:
    role_id: str
    prefix_sha256: str
    output_text: str
    latency_ms: float
    estimated_cost_usd: float
    provider: str
    cache_invariant: bool = True


class BudgetGuard:
    """Hard pre-call USD budget guard preventing runaway agent spend."""

    # Conservative blended estimates (USD per 1M tokens)
    INPUT_USD_PER_M = 0.30
    OUTPUT_USD_PER_M = 1.20

    def __init__(self, max_cost_usd: float = 0.45) -> None:
        if max_cost_usd < 0:
            raise ValueError("max_cost_usd must be non-negative")
        self.max_cost_usd = max_cost_usd
        self.spent_usd = 0.0
        self._lock = threading.Lock()

    def estimate_call_usd(self, prompt_chars: int, max_output_tokens: int = 512) -> float:
        input_tokens = max(1, prompt_chars // 4)
        return (input_tokens / 1_000_000.0) * self.INPUT_USD_PER_M + (
            max_output_tokens / 1_000_000.0
        ) * self.OUTPUT_USD_PER_M

    def reserve(self, estimated_usd: float) -> None:
        with self._lock:
            if self.spent_usd + estimated_usd > self.max_cost_usd + 1e-12:
                raise BudgetExceededError(
                    f"Projected spend ${self.spent_usd + estimated_usd:.4f} exceeds hard cap ${self.max_cost_usd:.4f}"
                )
            self.spent_usd += estimated_usd


def detect_provider(preferred: str = "auto") -> str:
    if preferred != "auto":
        return preferred
    if os.environ.get("GEMINI_API_KEY"):
        return "gemini"
    if os.environ.get("OPENAI_API_KEY"):
        return "openai"
    if os.environ.get("ANTHROPIC_API_KEY"):
        return "anthropic"
    return "replay"


def _http_post_json(url: str, headers: dict[str, str], payload: dict, timeout_s: float = 45.0) -> dict:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        return json.loads(resp.read().decode("utf-8"))


def call_provider(
    provider: str,
    prefix: CanonicalPrefix,
    suffix_prompt: str,
    budget: BudgetGuard,
    replay_fn: Callable[[str], str] | None = None,
) -> tuple[str, float]:
    """Dispatch a single stateless read-only worker call via stdlib HTTP or replay."""
    if provider == "replay":
        if replay_fn is None:
            raise RuntimeError("replay_fn is required when provider='replay'")
        return replay_fn(suffix_prompt), 0.0

    full_prompt = prefix.text + "\n" + suffix_prompt
    est_cost = budget.estimate_call_usd(len(full_prompt))
    budget.reserve(est_cost)

    if provider == "gemini":
        key = os.environ.get("GEMINI_API_KEY", "")
        model = os.environ.get("WAVEPROOF_GEMINI_MODEL", "gemini-2.5-flash")
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={key}"
        resp = _http_post_json(
            url,
            {"Content-Type": "application/json"},
            {
                "contents": [{"role": "user", "parts": [{"text": full_prompt}]}],
                "generationConfig": {"temperature": 0.0, "maxOutputTokens": 512},
            },
        )
        text = resp["candidates"][0]["content"]["parts"][0]["text"]
        return text, est_cost

    if provider == "openai":
        key = os.environ.get("OPENAI_API_KEY", "")
        model = os.environ.get("WAVEPROOF_OPENAI_MODEL", "gpt-4o-mini")
        resp = _http_post_json(
            "https://api.openai.com/v1/chat/completions",
            {"Content-Type": "application/json", "Authorization": f"Bearer {key}"},
            {
                "model": model,
                "temperature": 0.0,
                "max_tokens": 512,
                "messages": [
                    {"role": "system", "content": prefix.text},
                    {"role": "user", "content": suffix_prompt},
                ],
            },
        )
        return resp["choices"][0]["message"]["content"], est_cost

    if provider == "anthropic":
        key = os.environ.get("ANTHROPIC_API_KEY", "")
        model = os.environ.get("WAVEPROOF_ANTHROPIC_MODEL", "claude-3-5-haiku-latest")
        resp = _http_post_json(
            "https://api.anthropic.com/v1/messages",
            {
                "Content-Type": "application/json",
                "x-api-key": key,
                "anthropic-version": "2023-06-01",
            },
            {
                "model": model,
                "max_tokens": 512,
                "temperature": 0.0,
                "system": [
                    {"type": "text", "text": prefix.text, "cache_control": {"type": "ephemeral"}}
                ],
                "messages": [{"role": "user", "content": suffix_prompt}],
            },
        )
        return resp["content"][0]["text"], est_cost

    raise ValueError(f"Unsupported provider: {provider}")


def run_stateless_wave(
    requests: Sequence[WaveRequest],
    provider: str,
    budget: BudgetGuard,
    max_workers: int = 10,
    replay_fn: Callable[[str], str] | None = None,
) -> list[WaveResult]:
    """Execute a K-way stateless read-only fan-out wave with strict byte-exact prefix lock."""
    if not requests:
        return []

    unique_hashes = {req.prefix_sha256 for req in requests}
    if len(unique_hashes) != 1:
        raise PrefixInvarianceError(
            f"KV prefix invariance violated: expected 1 unique prefix SHA-256 across K={len(requests)} workers, got {len(unique_hashes)}"
        )

    def _run_one(req: WaveRequest) -> WaveResult:
        t0 = time.perf_counter()
        out, cost = call_provider(
            provider=provider,
            prefix=req.prefix,
            suffix_prompt=req.suffix_prompt,
            budget=budget,
            replay_fn=replay_fn,
        )
        dt_ms = (time.perf_counter() - t0) * 1000.0
        return WaveResult(
            role_id=req.role_id,
            prefix_sha256=req.prefix_sha256,
            output_text=out,
            latency_ms=dt_ms,
            estimated_cost_usd=cost,
            provider=provider,
            cache_invariant=True,
        )

    results: list[WaveResult] = []
    workers = max(1, min(max_workers, len(requests)))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        future_map = {pool.submit(_run_one, req): req.role_id for req in requests}
        for fut in as_completed(future_map):
            results.append(fut.result())

    order = {req.role_id: idx for idx, req in enumerate(requests)}
    results.sort(key=lambda r: order[r.role_id])
    return results
