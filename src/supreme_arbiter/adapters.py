"""Clean BYO-Provider worker adapters for Supreme Arbiter & Kahn Swarm.

Zero browser-profile scraping or private session cookies. Supports:
  - DryRunAdapter (deterministic offline simulation for CI/demos)
  - SubprocessCLIAdapter (wrap any local coding CLI: claude, codex, custom script)
  - OpenAICompatibleAdapter (stdlib HTTP adapter for any OpenAI/Anthropic/Gemini-compatible endpoint)
"""
from __future__ import annotations

import json
import os
import subprocess
import time
import urllib.request
from dataclasses import dataclass, field
from typing import Any, Callable, Protocol


@dataclass(frozen=True)
class WorkerResult:
    task_id: str
    ok: bool
    output: str
    duration_ms: float
    metadata: dict[str, Any] = field(default_factory=dict)


class WorkerAdapter(Protocol):
    def execute(self, task_id: str, prompt: str, **kwargs: Any) -> WorkerResult: ...


class DryRunAdapter:
    """Offline deterministic adapter for zero-API-key testing and demos."""

    def __init__(self, handler: Callable[[str, str], str] | None = None) -> None:
        self._handler = handler

    def execute(self, task_id: str, prompt: str, **kwargs: Any) -> WorkerResult:
        t0 = time.perf_counter()
        out = self._handler(task_id, prompt) if self._handler else f"[dry-run:{task_id}] verified: {prompt[:80]}"
        return WorkerResult(
            task_id=task_id,
            ok=True,
            output=out,
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            metadata={"adapter": "dry_run"},
        )


class SubprocessCLIAdapter:
    """Run any local CLI tool as a bounded worker subprocess."""

    def __init__(self, command: list[str], timeout_sec: int = 120) -> None:
        self.command = list(command)
        self.timeout_sec = timeout_sec

    def execute(self, task_id: str, prompt: str, **kwargs: Any) -> WorkerResult:
        t0 = time.perf_counter()
        proc = subprocess.run(
            self.command,
            input=prompt,
            text=True,
            capture_output=True,
            timeout=self.timeout_sec,
            check=False,
        )
        return WorkerResult(
            task_id=task_id,
            ok=proc.returncode == 0,
            output=proc.stdout if proc.returncode == 0 else proc.stderr,
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            metadata={"adapter": "subprocess", "returncode": proc.returncode},
        )


class OpenAICompatibleAdapter:
    """Stdlib-only BYO-key HTTP adapter for any OpenAI-compatible chat completions API."""

    def __init__(
        self,
        base_url: str | None = None,
        api_key_env: str = "OPENAI_API_KEY",
        model: str = "gpt-4o-mini",
        timeout_sec: int = 60,
    ) -> None:
        self.base_url = (base_url or os.environ.get("INTEGRITY_LLM_BASE_URL", "https://api.openai.com/v1")).rstrip("/")
        self.api_key_env = api_key_env
        self.model = model
        self.timeout_sec = timeout_sec

    def execute(self, task_id: str, prompt: str, **kwargs: Any) -> WorkerResult:
        api_key = os.environ.get(self.api_key_env, "")
        if not api_key:
            return WorkerResult(
                task_id=task_id,
                ok=False,
                output=f"Missing environment variable: {self.api_key_env}",
                duration_ms=0.0,
                metadata={"adapter": "openai_compat", "error": "missing_api_key"},
            )
        t0 = time.perf_counter()
        body = json.dumps({
            "model": kwargs.get("model", self.model),
            "messages": [{"role": "user", "content": prompt}],
        }).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {api_key}",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        content = data["choices"][0]["message"]["content"]
        return WorkerResult(
            task_id=task_id,
            ok=True,
            output=content,
            duration_ms=round((time.perf_counter() - t0) * 1000.0, 2),
            metadata={"adapter": "openai_compat", "model": self.model},
        )
