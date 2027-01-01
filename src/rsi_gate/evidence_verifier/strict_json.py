"""Strict JSON loader and validated canonical serializer (spec v4.3 §2)."""

from __future__ import annotations

import json
import math
from typing import Any

from constants import INT64_MAX, INT64_MIN, STRICT_JSON_MAX_BYTES, STRICT_JSON_MAX_DEPTH


class StrictJsonError(ValueError):
    """Raised when untrusted JSON violates size, depth, duplicate, surrogate, or number rules."""


def _prescan_json(text: str, max_depth: int = STRICT_JSON_MAX_DEPTH) -> None:
    depth = 0
    in_str = False
    escaped = False
    n = len(text)
    i = 0
    while i < n:
        ch = text[i]
        code = ord(ch)
        if 0xD800 <= code <= 0xDFFF:
            raise StrictJsonError("lone_surrogate")
        if in_str:
            if escaped:
                if ch == "u":
                    if i + 4 >= n:
                        raise StrictJsonError("truncated_unicode_escape")
                    try:
                        esc_val = int(text[i + 1 : i + 5], 16)
                    except ValueError as exc:
                        raise StrictJsonError("bad_unicode_escape") from exc
                    if 0xD800 <= esc_val <= 0xDBFF:
                        if i + 10 >= n or text[i + 5 : i + 7] != "\\u":
                            raise StrictJsonError("lone_high_surrogate_escape")
                        try:
                            low_val = int(text[i + 7 : i + 11], 16)
                        except ValueError as exc:
                            raise StrictJsonError("bad_low_surrogate_escape") from exc
                        if not (0xDC00 <= low_val <= 0xDFFF):
                            raise StrictJsonError("invalid_surrogate_pair")
                        i += 10
                    elif 0xDC00 <= esc_val <= 0xDFFF:
                        raise StrictJsonError("lone_low_surrogate_escape")
                    else:
                        i += 4
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_str = False
        else:
            if ch == '"':
                in_str = True
            elif ch in "{[":
                depth += 1
                if depth > max_depth:
                    raise StrictJsonError(f"depth_exceeded:{depth}>{max_depth}")
            elif ch in "}]":
                depth -= 1
                if depth < 0:
                    raise StrictJsonError("unbalanced_brackets")
        i += 1
    if in_str or depth != 0:
        raise StrictJsonError("unterminated_json")


def _parse_int_strict(raw: str) -> int:
    val = int(raw)
    if val < INT64_MIN or val > INT64_MAX:
        raise StrictJsonError("int64_overflow")
    return val


def _parse_float_strict(raw: str) -> float:
    val = float(raw)
    if not math.isfinite(val):
        raise StrictJsonError("nonfinite_float")
    return val


def _parse_constant_reject(raw: str) -> Any:
    raise StrictJsonError(f"forbidden_json_constant:{raw}")


def _object_pairs_no_dups(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise StrictJsonError(f"duplicate_key:{k[:32]}")
        out[k] = v
    return out


def loads_strict(raw: bytes | str, *, max_bytes: int = STRICT_JSON_MAX_BYTES, max_depth: int = STRICT_JSON_MAX_DEPTH) -> Any:
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) > max_bytes:
            raise StrictJsonError(f"size_exceeded:{len(raw)}>{max_bytes}")
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise StrictJsonError("invalid_utf8") from exc
    else:
        if len(raw) > max_bytes:
            raise StrictJsonError(f"size_exceeded:{len(raw)}>{max_bytes}")
        encoded = raw.encode("utf-8", errors="surrogatepass")
        if len(encoded) > max_bytes:
            raise StrictJsonError(f"size_exceeded:{len(encoded)}>{max_bytes}")
        text = raw
    if text.startswith("\ufeff"):
        raise StrictJsonError("bom_forbidden")
    _prescan_json(text, max_depth=max_depth)
    try:
        return json.loads(
            text,
            object_pairs_hook=_object_pairs_no_dups,
            parse_int=_parse_int_strict,
            parse_float=_parse_float_strict,
            parse_constant=_parse_constant_reject,
        )
    except StrictJsonError:
        raise
    except (json.JSONDecodeError, ValueError) as exc:
        raise StrictJsonError(f"json_decode_error:{exc}") from exc


def _validate_out_obj(obj: Any, depth: int = 0) -> None:
    if depth > STRICT_JSON_MAX_DEPTH:
        raise StrictJsonError("output_depth_exceeded")
    if isinstance(obj, str):
        if any(0xD800 <= ord(ch) <= 0xDFFF for ch in obj):
            raise StrictJsonError("output_lone_surrogate")
    elif isinstance(obj, bool) or obj is None:
        return
    elif isinstance(obj, int):
        if obj < INT64_MIN or obj > INT64_MAX:
            raise StrictJsonError("output_int64_overflow")
    elif isinstance(obj, float):
        if not math.isfinite(obj):
            raise StrictJsonError("output_nonfinite_float")
    elif isinstance(obj, list):
        for item in obj:
            _validate_out_obj(item, depth + 1)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise StrictJsonError("output_non_string_key")
            _validate_out_obj(k, depth + 1)
            _validate_out_obj(v, depth + 1)
    else:
        raise StrictJsonError(f"unsupported_json_type:{type(obj).__name__}")


def canonical_json_bytes(obj: Any) -> bytes:
    _validate_out_obj(obj)
    return json.dumps(
        obj,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def pretty_json_text(obj: Any) -> str:
    _validate_out_obj(obj)
    return json.dumps(obj, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
