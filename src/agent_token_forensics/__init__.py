"""Read-only JSONL token & prompt-cache burn forensics for AI coding agents."""

from __future__ import annotations

__version__ = "0.2.1"

from agent_token_forensics.analyzer import (
    DEFAULT_PRICING_PER_M,
    analyze_files,
    analyze_turns,
    format_markdown,
    format_text,
)
from agent_token_forensics.cli import main
from agent_token_forensics.parser import TurnRecord, collect_jsonl_files, parse_jsonl_file

__all__ = [
    "DEFAULT_PRICING_PER_M",
    "TurnRecord",
    "__version__",
    "analyze_files",
    "analyze_turns",
    "collect_jsonl_files",
    "format_markdown",
    "format_text",
    "main",
    "parse_jsonl_file",
]
