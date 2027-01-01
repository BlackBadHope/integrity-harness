"""Vendor-agnostic read-only JSONL transcript parser for AI coding agent logs."""

from __future__ import annotations

import json
import os
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SKIP_DIRS = frozenset({".git", "__pycache__", "node_modules", ".venv", "venv"})


@dataclass(frozen=True)
class TurnRecord:
    """Normalized token usage record for a single model invocation."""

    source_file: str
    line_number: int
    turn_index: int
    model: str
    input_tokens: int
    output_tokens: int
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0
    tools: tuple[str, ...] = field(default_factory=tuple)
    is_error: bool = False

    @property
    def total_context(self) -> int:
        return self.input_tokens + self.cache_read_tokens + self.cache_write_tokens

    @property
    def cache_hit_ratio(self) -> float:
        denom = self.total_context
        return (self.cache_read_tokens / denom) if denom > 0 else 0.0


def _as_int(value: Any) -> int:
    if isinstance(value, bool):
        return 0
    if isinstance(value, (int, float)) and value > 0:
        return int(value)
    return 0


def _extract_tools(obj: dict[str, Any]) -> tuple[str, ...]:
    names: list[str] = []
    raw_tc = obj.get("tool_calls")
    if isinstance(raw_tc, list):
        for item in raw_tc:
            if isinstance(item, dict):
                name = item.get("name") or (item.get("function") or {}).get("name")
                if isinstance(name, str) and name.strip():
                    names.append(name.strip())
    msg = obj.get("message")
    content = msg.get("content") if isinstance(msg, dict) else obj.get("content")
    if isinstance(content, list):
        for block in content:
            if isinstance(block, dict) and block.get("type") in {"tool_use", "function_call"}:
                name = block.get("name")
                if isinstance(name, str) and name.strip():
                    names.append(name.strip())
    return tuple(names)


def _extract_model(obj: dict[str, Any], default_model: str = "unknown") -> str:
    for container in (obj, obj.get("message"), obj.get("response"), obj.get("step_update"), obj.get("init")):
        if isinstance(container, dict):
            m = container.get("model") or container.get("modelVersion")
            if isinstance(m, str) and m.strip():
                return m.strip()
    return default_model


def _extract_usage_dict(obj: dict[str, Any]) -> dict[str, Any]:
    for key in ("usage", "usageMetadata"):
        val = obj.get(key)
        if isinstance(val, dict):
            return val
    for nested_key in ("message", "response", "payload", "step_update"):
        nested = obj.get(nested_key)
        if isinstance(nested, dict):
            for key in ("usage", "usageMetadata"):
                val = nested.get(key)
                if isinstance(val, dict):
                    return val
    return obj


def _extract_tokens(usage: dict[str, Any]) -> tuple[int, int, int, int]:
    """Return `(uncached_input, output, cache_read, cache_write)` across major vendor schemas."""
    # Anthropic / Claude Code / Antigravity
    in_tok = _as_int(usage.get("input_tokens"))
    out_tok = _as_int(usage.get("output_tokens"))
    cache_read = _as_int(usage.get("cache_read_input_tokens") or usage.get("cache_read_tokens"))
    cache_write = _as_int(usage.get("cache_creation_input_tokens") or usage.get("cache_creation_tokens"))

    # OpenAI / Codex / Cursor
    if in_tok == 0 and out_tok == 0 and ("prompt_tokens" in usage or "completion_tokens" in usage):
        prompt_tok = _as_int(usage.get("prompt_tokens"))
        out_tok = _as_int(usage.get("completion_tokens"))
        details = usage.get("prompt_tokens_details")
        if isinstance(details, dict):
            cache_read = _as_int(details.get("cached_tokens"))
        in_tok = max(0, prompt_tok - cache_read)

    # Gemini API
    if in_tok == 0 and out_tok == 0 and ("promptTokenCount" in usage or "candidatesTokenCount" in usage):
        prompt_tok = _as_int(usage.get("promptTokenCount"))
        out_tok = _as_int(usage.get("candidatesTokenCount"))
        cache_read = _as_int(usage.get("cachedContentTokenCount"))
        in_tok = max(0, prompt_tok - cache_read)

    return in_tok, out_tok, cache_read, cache_write


def parse_jsonl_file(path: Path, source_label: str | None = None) -> list[TurnRecord]:
    """Parse one JSONL transcript file read-only into normalized TurnRecord entries."""
    label = source_label if source_label is not None else path.name
    turns: list[TurnRecord] = []
    idx = 0
    session_model = "unknown"
    pending_tools: list[str] = []
    fallback_result: tuple[int, dict[str, Any], tuple[int, int, int, int]] | None = None

    with path.open("r", encoding="utf-8", errors="replace") as handle:
        for line_no, raw in enumerate(handle, start=1):
            stripped = raw.strip()
            if not stripped or not stripped.startswith("{"):
                continue
            try:
                obj = json.loads(stripped)
            except (json.JSONDecodeError, TypeError, ValueError):
                continue
            if not isinstance(obj, dict):
                continue

            ev = str(obj.get("event") or "").lower()
            if ev == "init":
                session_model = _extract_model(obj, default_model=session_model)
                continue

            # Antigravity CLI `agy --output-format stream-json`: tool events arrive as step_update(step_type="tool")
            su = obj.get("step_update")
            if isinstance(su, dict) and su.get("step_type") == "tool":
                if su.get("state") in {"DONE", "ERROR"}:
                    tname = su.get("tool_name") or (su.get("tool_info") or {}).get("name")
                    if isinstance(tname, str) and tname.strip():
                        if turns:
                            last = turns[-1]
                            turns[-1] = TurnRecord(
                                source_file=last.source_file,
                                line_number=last.line_number,
                                turn_index=last.turn_index,
                                model=last.model,
                                input_tokens=last.input_tokens,
                                output_tokens=last.output_tokens,
                                cache_read_tokens=last.cache_read_tokens,
                                cache_write_tokens=last.cache_write_tokens,
                                tools=(*last.tools, tname.strip()),
                                is_error=last.is_error or su.get("state") == "ERROR",
                            )
                        else:
                            pending_tools.append(tname.strip())
                continue

            # Avoid double-counting aggregate `result` summary when per-step usage already exists
            if ev == "result" and isinstance(obj.get("result"), dict):
                res_usage = obj["result"].get("usage")
                if isinstance(res_usage, dict):
                    toks = _extract_tokens(res_usage)
                    if any(toks):
                        fallback_result = (line_no, obj["result"], toks)
                continue

            usage = _extract_usage_dict(obj)
            in_tok, out_tok, cache_read, cache_write = _extract_tokens(usage)
            if in_tok == 0 and out_tok == 0 and cache_read == 0 and cache_write == 0:
                continue
            idx += 1
            status = str(obj.get("status") or (su.get("state") if isinstance(su, dict) else "") or "").upper()
            is_err = bool(obj.get("error") or status == "ERROR")
            tools = _extract_tools(obj)
            if pending_tools:
                tools = (*pending_tools, *tools)
                pending_tools.clear()
            turns.append(
                TurnRecord(
                    source_file=label,
                    line_number=line_no,
                    turn_index=idx,
                    model=_extract_model(obj, default_model=session_model),
                    input_tokens=in_tok,
                    output_tokens=out_tok,
                    cache_read_tokens=cache_read,
                    cache_write_tokens=cache_write,
                    tools=tools,
                    is_error=is_err,
                )
            )

    if not turns and fallback_result is not None:
        line_no, res_obj, (in_tok, out_tok, cache_read, cache_write) = fallback_result
        turns.append(
            TurnRecord(
                source_file=label,
                line_number=line_no,
                turn_index=1,
                model=_extract_model(res_obj, default_model=session_model),
                input_tokens=in_tok,
                output_tokens=out_tok,
                cache_read_tokens=cache_read,
                cache_write_tokens=cache_write,
                tools=tuple(pending_tools),
                is_error=str(res_obj.get("status") or "").upper() == "ERROR",
            )
        )
    return turns


def collect_jsonl_entries(raw_paths: Iterable[str]) -> list[tuple[Path, str]]:
    """Resolve file/directory inputs into sorted deduplicated `(path, source_label)` pairs.

    Directory scans key each file by its POSIX relative path from the scan root
    (e.g. `run1/transcript.jsonl`), falling back to `path.name` only for single-file
    inputs. Any remaining cross-root label collisions are disambiguated automatically.
    """
    entries: dict[Path, str] = {}
    for raw in raw_paths:
        target = Path(raw).expanduser().absolute()
        if not target.exists():
            raise FileNotFoundError(f"path does not exist: {target}")
        if target.is_file():
            entries.setdefault(target, target.name)
            continue
        for cur_root, dirs, files in os.walk(target):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for fname in sorted(files):
                if fname.lower().endswith(".jsonl"):
                    fpath = Path(cur_root) / fname
                    rel = fpath.relative_to(target).as_posix()
                    entries.setdefault(fpath, rel)

    sorted_items = sorted(entries.items(), key=lambda item: item[0])
    label_counts: dict[str, int] = {}
    for _p, lbl in sorted_items:
        label_counts[lbl] = label_counts.get(lbl, 0) + 1

    if any(count > 1 for count in label_counts.values()):
        colliding_paths = [p for p, lbl in sorted_items if label_counts[lbl] > 1]
        try:
            common = Path(os.path.commonpath([str(p.parent) for p in colliding_paths]))
        except ValueError:
            common = None
        disambiguated: list[tuple[Path, str]] = []
        for fpath, lbl in sorted_items:
            final_lbl = lbl
            if label_counts[lbl] > 1:
                if common is not None:
                    try:
                        final_lbl = fpath.relative_to(common).as_posix()
                    except ValueError:
                        final_lbl = fpath.as_posix()
                else:
                    final_lbl = fpath.as_posix()
            disambiguated.append((fpath, final_lbl))
        return disambiguated

    return sorted_items


def collect_jsonl_files(raw_paths: Iterable[str]) -> list[Path]:
    """Resolve file and directory paths into a sorted deduplicated list of `.jsonl` files."""
    return [fpath for fpath, _label in collect_jsonl_entries(raw_paths)]
