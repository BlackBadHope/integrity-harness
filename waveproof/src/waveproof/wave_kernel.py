"""Stateless K-way read-only fan-out kernel with byte-exact KV prefix invariance lock."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
import hashlib
import json
import math
import os
import re
import socket
import threading
import time
import urllib.error
import urllib.request
from typing import Callable, Sequence


class PrefixInvarianceError(RuntimeError):
    """Raised when a stateless wave attempts to dispatch heterogeneous prefixes."""


class BudgetExceededError(RuntimeError):
    """Raised when an API call would exceed the hard pre-call USD cost cap."""


class ProviderError(RuntimeError):
    """Raised when an upstream LLM provider call fails, times out, or returns malformed data."""

    def __init__(
        self,
        message: str,
        *,
        provider: str = "",
        status_code: int | None = None,
        retryable: bool = False,
    ) -> None:
        super().__init__(message)
        self.provider = provider
        self.status_code = status_code
        self.retryable = retryable


# Explicit model pricing table: (input_usd_per_1M_tokens, output_usd_per_1M_tokens)
MODEL_PRICING_USD_PER_M: dict[str, tuple[float, float]] = {
    "gemini-2.0-flash": (0.10, 0.40),
    "gemini-2.5-flash": (0.30, 2.50),
    "gemini-2.5-pro": (1.25, 10.00),
    "gpt-4o-mini": (0.15, 0.60),
    "gpt-4o": (2.50, 10.00),
    "gpt-4.1-mini": (0.40, 1.60),
    "gpt-4.1": (2.00, 8.00),
    "claude-3-5-haiku-latest": (0.80, 4.00),
    "claude-3-5-sonnet-latest": (3.00, 15.00),
    "claude-3-7-sonnet-latest": (3.00, 15.00),
    "claude-opus-4-1": (15.00, 75.00),
}

# Conservative fallback for unlisted models so unknown expensive models cannot under-estimate budget.
DEFAULT_UNKNOWN_MODEL_PRICING: tuple[float, float] = (15.00, 75.00)

_MODEL_NAME_RE = re.compile(r"^[A-Za-z0-9._:-]+$")


def lookup_model_pricing(model: str | None) -> tuple[float, float]:
    """Resolve (input_usd_per_m, output_usd_per_m) from MODEL_PRICING_USD_PER_M with conservative fallback."""
    if not model:
        return (BudgetGuard.INPUT_USD_PER_M, BudgetGuard.OUTPUT_USD_PER_M)
    norm = model.strip().lower()
    if norm in MODEL_PRICING_USD_PER_M:
        return MODEL_PRICING_USD_PER_M[norm]
    # Prefix match for dated snapshots (e.g. gpt-4o-2024-11-20), longest prefix first
    for key in sorted(MODEL_PRICING_USD_PER_M, key=len, reverse=True):
        if norm.startswith(key + "-"):
            return MODEL_PRICING_USD_PER_M[key]
    return DEFAULT_UNKNOWN_MODEL_PRICING


def _validate_model_name(model: str) -> str:
    if not isinstance(model, str) or not model or not _MODEL_NAME_RE.fullmatch(model) or ".." in model:
        raise ValueError(f"Invalid model identifier: {model!r}")
    return model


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

    # Fallback blended estimates when no model name is supplied (USD per 1M tokens)
    INPUT_USD_PER_M = 0.30
    OUTPUT_USD_PER_M = 1.20

    def __init__(self, max_cost_usd: float = 0.45) -> None:
        if not math.isfinite(max_cost_usd) or max_cost_usd < 0:
            raise ValueError("max_cost_usd must be a finite non-negative number")
        self.max_cost_usd = float(max_cost_usd)
        self.spent_usd = 0.0
        self._lock = threading.Lock()

    def estimate_call_usd(
        self,
        prompt_chars: int,
        max_output_tokens: int = 512,
        model: str | None = None,
    ) -> float:
        in_rate, out_rate = lookup_model_pricing(model)
        input_tokens = max(1, prompt_chars // 4)
        return (input_tokens / 1_000_000.0) * in_rate + (
            max_output_tokens / 1_000_000.0
        ) * out_rate

    def reserve(self, estimated_usd: float) -> None:
        if not math.isfinite(estimated_usd) or estimated_usd < 0:
            raise ValueError("estimated_usd must be a finite non-negative number")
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


def _redact_secret(text: str, secret: str) -> str:
    if secret and secret in text:
        return text.replace(secret, "[REDACTED]")
    return text


def _build_provider_request(
    provider: str,
    prefix: CanonicalPrefix,
    suffix_prompt: str,
    *,
    model: str,
    api_key: str,
    endpoint_url: str | None = None,
) -> tuple[str, dict[str, str], dict]:
    """Build (url, headers, json_payload) with API keys strictly in request headers, never in URLs."""
    validated_model = _validate_model_name(model)
    full_prompt = prefix.text + "\n" + suffix_prompt

    if provider == "gemini":
        url = endpoint_url or (
            f"https://generativelanguage.googleapis.com/v1beta/models/{validated_model}:generateContent"
        )
        headers = {
            "Content-Type": "application/json",
            "x-goog-api-key": api_key,
        }
        payload = {
            "contents": [{"role": "user", "parts": [{"text": full_prompt}]}],
            "generationConfig": {"temperature": 0.0, "maxOutputTokens": 512},
        }
        return url, headers, payload

    if provider == "openai":
        url = endpoint_url or "https://api.openai.com/v1/chat/completions"
        headers = {
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        }
        payload = {
            "model": validated_model,
            "temperature": 0.0,
            "max_tokens": 512,
            "messages": [
                {"role": "system", "content": prefix.text},
                {"role": "user", "content": suffix_prompt},
            ],
        }
        return url, headers, payload

    if provider == "anthropic":
        url = endpoint_url or "https://api.anthropic.com/v1/messages"
        headers = {
            "Content-Type": "application/json",
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
        }
        payload = {
            "model": validated_model,
            "max_tokens": 512,
            "temperature": 0.0,
            "system": [
                {"type": "text", "text": prefix.text, "cache_control": {"type": "ephemeral"}}
            ],
            "messages": [{"role": "user", "content": suffix_prompt}],
        }
        return url, headers, payload

    raise ValueError(f"Unsupported provider: {provider}")


def _http_post_json(
    url: str,
    headers: dict[str, str],
    payload: dict,
    timeout_s: float = 45.0,
    *,
    provider: str = "",
    secret_to_redact: str = "",
) -> dict:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            raw = resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        snippet = ""
        try:
            snippet = exc.read().decode("utf-8", errors="replace")[:200]
        except Exception:
            snippet = ""
        finally:
            try:
                exc.close()
            except Exception:
                pass
        safe_msg = _redact_secret(f"Provider {provider} HTTP {exc.code}: {snippet}", secret_to_redact)
        raise ProviderError(
            safe_msg,
            provider=provider,
            status_code=exc.code,
            retryable=(exc.code == 429 or exc.code >= 500),
        ) from None
    except (TimeoutError, socket.timeout):
        raise ProviderError(
            f"Provider {provider} request timed out after {timeout_s:.2f}s",
            provider=provider,
            status_code=None,
            retryable=True,
        ) from None
    except urllib.error.URLError as exc:
        reason = _redact_secret(str(exc.reason), secret_to_redact)
        is_to = isinstance(exc.reason, (TimeoutError, socket.timeout))
        raise ProviderError(
            f"Provider {provider} transport error: {reason}",
            provider=provider,
            status_code=None,
            retryable=is_to,
        ) from None
    except (OSError, UnicodeDecodeError) as exc:
        safe_msg = _redact_secret(str(exc), secret_to_redact)
        raise ProviderError(
            f"Provider {provider} I/O error: {safe_msg}",
            provider=provider,
            status_code=None,
            retryable=False,
        ) from None

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ProviderError(
            f"Provider {provider} returned invalid JSON: {exc.msg}",
            provider=provider,
            status_code=None,
            retryable=False,
        ) from None
    if not isinstance(parsed, dict):
        raise ProviderError(
            f"Provider {provider} returned non-object JSON payload",
            provider=provider,
            status_code=None,
            retryable=False,
        )
    return parsed


def _extract_provider_text(provider: str, resp: dict) -> str:
    try:
        if provider == "gemini":
            text = resp["candidates"][0]["content"]["parts"][0]["text"]
        elif provider == "openai":
            text = resp["choices"][0]["message"]["content"]
        elif provider == "anthropic":
            text = resp["content"][0]["text"]
        else:
            raise ValueError(f"Unsupported provider: {provider}")
    except (KeyError, IndexError, TypeError) as exc:
        raise ProviderError(
            f"Provider {provider} returned malformed response schema ({type(exc).__name__})",
            provider=provider,
            status_code=None,
            retryable=False,
        ) from None
    if not isinstance(text, str):
        raise ProviderError(
            f"Provider {provider} returned non-string text content",
            provider=provider,
            status_code=None,
            retryable=False,
        )
    return text


def call_provider(
    provider: str,
    prefix: CanonicalPrefix,
    suffix_prompt: str,
    budget: BudgetGuard,
    replay_fn: Callable[[str], str] | None = None,
    *,
    timeout_s: float = 45.0,
    endpoint_url: str | None = None,
) -> tuple[str, float]:
    """Dispatch a single stateless read-only worker call via stdlib HTTP or replay."""
    if not math.isfinite(timeout_s) or timeout_s <= 0:
        raise ValueError("timeout_s must be a finite positive number")

    if provider == "replay":
        if replay_fn is None:
            raise RuntimeError("replay_fn is required when provider='replay'")
        return replay_fn(suffix_prompt), 0.0

    if provider == "gemini":
        key = os.environ.get("GEMINI_API_KEY", "").strip()
        model = os.environ.get("WAVEPROOF_GEMINI_MODEL", "gemini-2.5-flash")
    elif provider == "openai":
        key = os.environ.get("OPENAI_API_KEY", "").strip()
        model = os.environ.get("WAVEPROOF_OPENAI_MODEL", "gpt-4o-mini")
    elif provider == "anthropic":
        key = os.environ.get("ANTHROPIC_API_KEY", "").strip()
        model = os.environ.get("WAVEPROOF_ANTHROPIC_MODEL", "claude-3-5-haiku-latest")
    else:
        raise ValueError(f"Unsupported provider: {provider}")

    if not key:
        raise ProviderError(
            f"Provider {provider} API key environment variable is missing or empty",
            provider=provider,
            status_code=None,
            retryable=False,
        )

    url, headers, payload = _build_provider_request(
        provider,
        prefix,
        suffix_prompt,
        model=model,
        api_key=key,
        endpoint_url=endpoint_url,
    )

    full_prompt = prefix.text + "\n" + suffix_prompt
    est_cost = budget.estimate_call_usd(len(full_prompt), max_output_tokens=512, model=model)
    budget.reserve(est_cost)

    resp = _http_post_json(
        url,
        headers,
        payload,
        timeout_s=timeout_s,
        provider=provider,
        secret_to_redact=key,
    )
    text = _extract_provider_text(provider, resp)
    return text, est_cost


def run_stateless_wave(
    requests: Sequence[WaveRequest],
    provider: str,
    budget: BudgetGuard,
    max_workers: int = 10,
    replay_fn: Callable[[str], str] | None = None,
    *,
    timeout_s: float = 45.0,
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
            timeout_s=timeout_s,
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
