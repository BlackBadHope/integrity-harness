"""Zero-dependency, strictly read-only MCP JSON-RPC 2.0 server over stdio."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any, TextIO

from agent_token_forensics import __version__
from agent_token_forensics.analyzer import analyze_files, format_markdown
from agent_token_forensics.parser import SKIP_DIRS

JSONRPC_VERSION = "2.0"
DEFAULT_PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "agent-token-forensics"

DEFAULT_ALLOWED_ROOT_NAMES: tuple[str, ...] = (".claude", ".codex", ".cursor", ".gemini")
ENV_ALLOWED_ROOTS = "AGENT_TOKEN_FORENSICS_ALLOWED_ROOTS"
DEFAULT_MAX_FILES = 256
DEFAULT_MAX_TOTAL_BYTES = 64 * 1024 * 1024  # 64 MiB

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602


def _configure_utf8_stdio() -> None:
    """Ensure stdout/stderr use UTF-8 with replacement on Windows consoles (cp1251/cp1252)."""
    for stream in (sys.stdout, sys.stderr):
        reconfig = getattr(stream, "reconfigure", None)
        if callable(reconfig):
            try:
                reconfig(encoding="utf-8", errors="replace")
            except (OSError, ValueError, AttributeError):
                pass


def resolve_allowed_roots(
    extra_roots: Iterable[str | Path] | None = None,
    *,
    home: Path | None = None,
) -> tuple[Path, ...]:
    """Build canonical allowlist of transcript root directories for MCP `analyze_transcripts`."""
    base_home = (home if home is not None else Path.home()).expanduser().resolve()
    candidates: list[Path] = [base_home / name for name in DEFAULT_ALLOWED_ROOT_NAMES]

    env_raw = os.environ.get(ENV_ALLOWED_ROOTS, "")
    if env_raw.strip():
        for part in env_raw.split(os.pathsep):
            cleaned = part.strip()
            if cleaned:
                candidates.append(Path(cleaned).expanduser())

    if extra_roots:
        for item in extra_roots:
            if isinstance(item, Path):
                candidates.append(item.expanduser())
            elif isinstance(item, str) and item.strip():
                candidates.append(Path(item.strip()).expanduser())

    resolved: list[Path] = []
    seen: set[Path] = set()
    for cand in candidates:
        try:
            canon = cand.resolve()
        except OSError:
            continue
        if canon not in seen:
            seen.add(canon)
            resolved.append(canon)
    return tuple(resolved)


def _is_within_roots(candidate: Path, allowed_roots: Sequence[Path]) -> bool:
    for root in allowed_roots:
        try:
            if candidate.is_relative_to(root):
                return True
        except ValueError:
            continue
    return False


def _collect_bounded_mcp_files(
    raw_path: str,
    *,
    allowed_roots: Sequence[Path],
    max_files: int = DEFAULT_MAX_FILES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
) -> list[str]:
    """Validate MCP target path against allowlist before checking existence, then collect bounded `.jsonl` files."""
    # Canonicalize BEFORE checking existence to prevent arbitrary file-existence oracle.
    try:
        target = Path(raw_path).expanduser().resolve()
    except OSError as exc:
        raise ValueError(f"invalid path: {exc}") from None

    if not _is_within_roots(target, allowed_roots):
        raise PermissionError(
            "path is outside allowed transcript roots "
            f"(configure {ENV_ALLOWED_ROOTS} or pass --allow-root)"
        )

    if not target.exists():
        raise FileNotFoundError(f"path does not exist: {raw_path}")

    if target.is_file():
        size = target.stat().st_size
        if size > max_total_bytes:
            raise ValueError(f"file exceeds max_total_bytes limit ({size} > {max_total_bytes})")
        return [str(target)]

    collected: list[str] = []
    total_bytes = 0
    for cur_root, dirs, files in os.walk(target, followlinks=False):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for fname in sorted(files):
            if not fname.lower().endswith(".jsonl"):
                continue
            fpath = Path(cur_root) / fname
            if fpath.is_symlink():
                try:
                    real = fpath.resolve()
                except OSError:
                    continue
                if not _is_within_roots(real, allowed_roots):
                    raise PermissionError("symlink target escapes allowed transcript roots")
            try:
                fsize = fpath.stat().st_size
            except OSError:
                continue
            if len(collected) + 1 > max_files:
                raise ValueError(f"directory exceeds max_files limit ({max_files})")
            total_bytes += fsize
            if total_bytes > max_total_bytes:
                raise ValueError(f"directory exceeds max_total_bytes limit ({max_total_bytes})")
            collected.append(str(fpath))
    return collected

TOOLS: list[dict[str, Any]] = [
    {
        "name": "analyze_transcripts",
        "description": (
            "Strictly read-only analysis of a JSONL transcript file or directory. "
            "Detects prompt-cache bust events, compaction inflection points, retry loops, "
            "top tools by attributed tokens, and estimated USD cost/savings. "
            "Performs zero writes and zero network calls."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Path to a JSONL transcript file or directory of JSONL files.",
                },
                "compact_threshold": {
                    "type": "integer",
                    "description": "Context token threshold for compaction inflection detection.",
                    "default": 80_000,
                    "minimum": 1,
                },
                "post_compact_target": {
                    "type": "integer",
                    "description": "Target context tokens after compaction for savings estimation.",
                    "default": 20_000,
                    "minimum": 0,
                },
                "output_format": {
                    "type": "string",
                    "description": "Output format: 'json' for structured payload or 'markdown' for summary table.",
                    "enum": ["json", "markdown"],
                    "default": "json",
                },
            },
            "required": ["path"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
    {
        "name": "forensics_about",
        "description": (
            "Return server version, supported multi-vendor JSONL transcript schemas, "
            "and strict read-only / zero-telemetry / zero-dependency guarantees."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": False,
        },
    },
]

SUPPORTED_TRANSCRIPT_SCHEMAS: list[dict[str, Any]] = [
    {
        "vendor": "Claude Code / Anthropic",
        "fields": [
            "usage.input_tokens",
            "usage.output_tokens",
            "usage.cache_read_input_tokens",
            "usage.cache_creation_input_tokens",
        ],
    },
    {
        "vendor": "OpenAI / Codex / Cursor",
        "fields": [
            "usage.prompt_tokens",
            "usage.completion_tokens",
            "usage.prompt_tokens_details.cached_tokens",
        ],
    },
    {
        "vendor": "Gemini",
        "fields": [
            "usageMetadata.promptTokenCount",
            "usageMetadata.candidatesTokenCount",
            "usageMetadata.cachedContentTokenCount",
        ],
    },
    {
        "vendor": "Antigravity",
        "fields": [
            "input_tokens",
            "output_tokens",
            "cache_read_tokens",
            "step_update.usage",
        ],
    },
]


def _success_response(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": JSONRPC_VERSION, "id": req_id, "result": result}


def _error_response(req_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": JSONRPC_VERSION, "id": req_id, "error": {"code": code, "message": message}}


def _tool_result(text: str, *, is_error: bool = False) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "isError": is_error}


def _validate_int_arg(arguments: dict[str, Any], key: str, default: int, *, minimum: int) -> int:
    value = arguments.get(key)
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"'{key}' must be an integer")
    if value < minimum:
        raise ValueError(f"'{key}' must be >= {minimum}")
    return value


def _call_analyze_transcripts(
    arguments: dict[str, Any],
    *,
    allowed_roots: Sequence[Path] | None = None,
    max_files: int = DEFAULT_MAX_FILES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
) -> dict[str, Any]:
    raw_path = arguments.get("path")
    if not isinstance(raw_path, str) or not raw_path.strip():
        return _tool_result(
            json.dumps({"error": "'path' must be a non-empty string"}, ensure_ascii=False),
            is_error=True,
        )

    try:
        compact_threshold = _validate_int_arg(arguments, "compact_threshold", 80_000, minimum=1)
        post_compact_target = _validate_int_arg(arguments, "post_compact_target", 20_000, minimum=0)
    except ValueError as exc:
        return _tool_result(json.dumps({"error": str(exc)}, ensure_ascii=False), is_error=True)

    output_format = arguments.get("output_format", "json")
    if output_format is None:
        output_format = "json"
    if not isinstance(output_format, str) or output_format not in {"json", "markdown"}:
        return _tool_result(
            json.dumps({"error": "'output_format' must be 'json' or 'markdown'"}, ensure_ascii=False),
            is_error=True,
        )

    roots = tuple(allowed_roots) if allowed_roots is not None else resolve_allowed_roots()
    try:
        bounded_files = _collect_bounded_mcp_files(
            raw_path,
            allowed_roots=roots,
            max_files=max_files,
            max_total_bytes=max_total_bytes,
        )
    except (PermissionError, FileNotFoundError, OSError, ValueError) as exc:
        return _tool_result(json.dumps({"error": str(exc)}, ensure_ascii=False), is_error=True)

    try:
        report = analyze_files(
            bounded_files,
            compact_threshold=compact_threshold,
            post_compact_target=post_compact_target,
        )
    except (FileNotFoundError, OSError, ValueError) as exc:
        return _tool_result(json.dumps({"error": str(exc)}, ensure_ascii=False), is_error=True)

    if output_format == "markdown":
        return _tool_result(format_markdown(report))

    payload: dict[str, Any] = {
        **report,
        "compaction_inflection_points": report["compaction_recommendations"],
        "cost_summary": {
            "estimated_cost_usd": report["estimated_cost_usd"],
            "estimated_compaction_savings_pct": report["estimated_compaction_savings_pct"],
            "estimated_compaction_savings_usd": report["estimated_compaction_savings_usd"],
            "total_context_tokens": report["total_context_tokens"],
            "cache_hit_ratio": report["cache_hit_ratio"],
        },
        "read_only": True,
    }
    return _tool_result(json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True))


def _call_forensics_about() -> dict[str, Any]:
    about = {
        "name": SERVER_NAME,
        "version": __version__,
        "license": "MIT",
        "repository": "https://github.com/BlackBadHope/agent-token-forensics",
        "supported_transcript_schemas": SUPPORTED_TRANSCRIPT_SCHEMAS,
        "guarantees": {
            "read_only": True,
            "zero_telemetry": True,
            "zero_network_calls": True,
            "zero_external_dependencies": True,
            "python_stdlib_only": True,
        },
        "tools": [tool["name"] for tool in TOOLS],
    }
    return _tool_result(json.dumps(about, ensure_ascii=False, indent=2, sort_keys=True))


def handle_request(
    message: Any,
    *,
    allowed_roots: Sequence[Path] | None = None,
    max_files: int = DEFAULT_MAX_FILES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
) -> dict[str, Any] | None:
    """Process one decoded JSON-RPC 2.0 message and return a response dict or None for notifications."""
    if not isinstance(message, dict):
        return _error_response(None, INVALID_REQUEST, "Request must be a JSON object")

    has_id = "id" in message
    req_id = message.get("id")

    if message.get("jsonrpc") != JSONRPC_VERSION:
        return _error_response(req_id, INVALID_REQUEST, "Invalid or missing jsonrpc version; expected '2.0'")

    method = message.get("method")
    if not isinstance(method, str) or not method:
        return _error_response(req_id, INVALID_REQUEST, "Missing or invalid 'method'")

    params = message.get("params")
    if params is not None and not isinstance(params, dict):
        if not has_id:
            return None
        return _error_response(req_id, INVALID_PARAMS, "'params' must be a JSON object")
    params_dict: dict[str, Any] = params if isinstance(params, dict) else {}

    if method == "notifications/initialized" or not has_id:
        return None

    if method == "initialize":
        client_version = params_dict.get("protocolVersion")
        protocol_version = (
            client_version.strip()
            if isinstance(client_version, str) and client_version.strip()
            else DEFAULT_PROTOCOL_VERSION
        )
        return _success_response(
            req_id,
            {
                "protocolVersion": protocol_version,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": __version__},
            },
        )

    if method == "ping":
        return _success_response(req_id, {})

    if method == "tools/list":
        return _success_response(req_id, {"tools": TOOLS})

    if method == "tools/call":
        tool_name = params_dict.get("name")
        if not isinstance(tool_name, str) or not tool_name:
            return _error_response(req_id, INVALID_PARAMS, "tools/call requires a non-empty string 'name'")
        arguments = params_dict.get("arguments", {})
        if arguments is None:
            arguments = {}
        if not isinstance(arguments, dict):
            return _error_response(req_id, INVALID_PARAMS, "tools/call 'arguments' must be a JSON object")

        if tool_name == "analyze_transcripts":
            return _success_response(
                req_id,
                _call_analyze_transcripts(
                    arguments,
                    allowed_roots=allowed_roots,
                    max_files=max_files,
                    max_total_bytes=max_total_bytes,
                ),
            )
        if tool_name == "forensics_about":
            return _success_response(req_id, _call_forensics_about())
        return _error_response(req_id, INVALID_PARAMS, f"Unknown tool: {tool_name}")

    return _error_response(req_id, METHOD_NOT_FOUND, f"Method not found: {method}")


def handle_line(
    raw_line: str,
    *,
    allowed_roots: Sequence[Path] | None = None,
    max_files: int = DEFAULT_MAX_FILES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
) -> dict[str, Any] | None:
    """Decode and dispatch one newline-delimited JSON-RPC 2.0 line."""
    stripped = raw_line.strip()
    if not stripped:
        return None
    try:
        message = json.loads(stripped)
    except json.JSONDecodeError as exc:
        return _error_response(None, PARSE_ERROR, f"Parse error: {exc.msg}")
    return handle_request(
        message,
        allowed_roots=allowed_roots,
        max_files=max_files,
        max_total_bytes=max_total_bytes,
    )


def run_stdio(
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    *,
    allowed_roots: Iterable[str | Path] | None = None,
    max_files: int = DEFAULT_MAX_FILES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
) -> int:
    """Run the newline-delimited JSON-RPC 2.0 MCP server loop on stdin/stdout."""
    if stdin is None and stdout is None:
        _configure_utf8_stdio()
    in_stream = stdin if stdin is not None else sys.stdin
    out_stream = stdout if stdout is not None else sys.stdout
    resolved_roots = resolve_allowed_roots(allowed_roots)
    for raw_line in in_stream:
        response = handle_line(
            raw_line,
            allowed_roots=resolved_roots,
            max_files=max_files,
            max_total_bytes=max_total_bytes,
        )
        if response is not None:
            out_stream.write(json.dumps(response, ensure_ascii=False, separators=(",", ":")) + "\n")
            out_stream.flush()
    return 0


def main(argv: list[str] | None = None) -> int:
    """Module entrypoint for `python -m agent_token_forensics.mcp_server`."""
    _configure_utf8_stdio()
    parser = argparse.ArgumentParser(
        prog="python -m agent_token_forensics.mcp_server",
        description="Runs the strictly read-only MCP JSON-RPC 2.0 server over stdio.",
    )
    parser.add_argument(
        "--allow-root",
        action="append",
        default=[],
        help=(
            "Additional allowed transcript root directory (repeatable; defaults include "
            "~/.claude, ~/.codex, ~/.cursor, ~/.gemini)."
        ),
    )
    parser.add_argument(
        "--max-files",
        type=int,
        default=DEFAULT_MAX_FILES,
        help=f"Maximum JSONL files scanned per tool call (default: {DEFAULT_MAX_FILES}).",
    )
    parser.add_argument(
        "--max-bytes",
        type=int,
        default=DEFAULT_MAX_TOTAL_BYTES,
        help=f"Maximum cumulative bytes scanned per tool call (default: {DEFAULT_MAX_TOTAL_BYTES}).",
    )
    args = parser.parse_args(argv)
    return run_stdio(
        allowed_roots=args.allow_root,
        max_files=max(1, args.max_files),
        max_total_bytes=max(1, args.max_bytes),
    )


if __name__ == "__main__":
    raise SystemExit(main())
