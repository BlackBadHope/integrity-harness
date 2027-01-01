"""Stage 2 per-tool integrity-web-gate validator, RO CDP message filter, and PID kill (spec v4.3 §3.1, D.2)."""

from __future__ import annotations

import hmac
import re
import subprocess
from typing import Any
import urllib.parse

from sanitize import prewrite_scrub

# Appendix D.2 strict per-tool key allowlists (additionalProperties: false)
TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    "web_fetch": {
        "required": frozenset({"url"}),
        "allowed": frozenset({"url", "tier", "method", "respect_robots", "frame_untrusted"}),
        "must_equal": {"tier": "http", "method": "GET", "respect_robots": True, "frame_untrusted": True},
    },
    "web_extract": {
        "required": frozenset({"url"}),
        "allowed": frozenset({"url"}),
        "must_equal": {},
    },
    "web_probe": {
        "required": frozenset({"url"}),
        "allowed": frozenset({"url"}),
        "must_equal": {},
    },
    "web_browser_inspect": {
        "required": frozenset({"url"}),
        "allowed": frozenset({
            "url",
            "respect_robots",
            "headless",
            "network_include_body",
            "screenshot_include_base64",
            "include",
            "user_authenticated_session",
            "cdp_url",
        }),
        "must_equal": {
            "respect_robots": True,
            "headless": True,
            "network_include_body": False,
            "screenshot_include_base64": False,
        },
    },
    "web_browser_session": {
        "required": frozenset({"action"}),
        "allowed": frozenset({
            "action",
            "url",
            "session_id",
            "tab_id",
            "user_authenticated_session",
            "cdp_url",
        }),
        "must_equal": {},
    },
}

_ALLOWED_SESSION_ACTIONS = frozenset({"navigate", "new_tab", "snapshot", "get_url", "get_title", "close_tab"})
_ALLOWED_INSPECT_INCLUDE = frozenset({"snapshot"})
_BLOCKED_HTTP_CDP_PATHS = ("/json", "/json/new", "/json/activate", "/json/close", "/json/list")
_ALLOWED_HTTP_CDP_PREFIXES = ("/devtools/browser/", "/devtools/page/")
_X_STATUS_PATH_RE = re.compile(r"^/[A-Za-z0-9_]{1,15}/status/\d{1,22}\Z")
_LOOPBACK_HOST_RE = re.compile(r"^(?:127\.0\.0\.1|localhost|\[::1\])(?::(\d{1,5}))?\Z", re.I)
_ALLOWED_CDP_METHODS = frozenset({
    "DOM.getDocument",
    "DOM.getOuterHTML",
    "Accessibility.getFullAXTree",
    "Page.navigate",
    "Page.getFrameTree",
    "Page.getNavigationHistory",
    "Target.getTargets",
})
_BLOCKED_CDP_PREFIXES = (
    "Runtime.",
    "DOMStorage.",
    "Fetch.",
    "Input.",
    "Storage.getCookies",
    "Storage.setCookies",
    "Storage.clearCookies",
    "Network.getCookies",
    "Network.getAllCookies",
    "Network.setCookie",
    "Network.deleteCookies",
    "Page.addScriptToEvaluateOnNewDocument",
    "Page.captureScreenshot",
)
_STRIPPED_EVENT_METHODS = frozenset({
    "Network.requestWillBeSentExtraInfo",
    "Network.responseReceivedExtraInfo",
})
_STRIP_HEADER_NAMES = frozenset({
    "cookie", "set-cookie", "authorization", "proxy-authorization",
    "x-csrf-token", "x-xsrf-token", "www-authenticate", "sec-websocket-key",
    "x-auth-token", "x-api-key", "x-twitter-auth-type", "x-guest-token",
})
_MAX_SCRUB_DEPTH = 32
_MIN_CDP_TOKEN_LEN = 16


class CdpPolicyError(PermissionError):
    """Raised when a tool call, CDP HTTP endpoint, or CDP message violates RO policy."""


def _validate_loopback_cdp_url(cdp_url: Any) -> None:
    if not isinstance(cdp_url, str) or any(ord(ch) < 0x20 for ch in cdp_url):
        raise CdpPolicyError("cdp_url_invalid")
    p = urllib.parse.urlsplit(cdp_url)
    if (
        p.scheme.lower() not in ("ws", "http")
        or p.username is not None
        or p.password is not None
        or "@" in p.netloc
        or "#" in cdp_url
        or p.fragment
    ):
        raise CdpPolicyError("cdp_url_bad_scheme_or_parts")
    if (p.hostname or "").lower() not in ("127.0.0.1", "localhost", "::1"):
        raise CdpPolicyError("cdp_url_non_loopback")
    try:
        port = p.port
    except ValueError as exc:
        raise CdpPolicyError("cdp_url_bad_port") from exc
    if port is None or not (1 <= port <= 65535):
        raise CdpPolicyError("cdp_url_bad_port")


def validate_mcp_tool_args(tool_name: str, args: dict[str, Any]) -> None:
    """Enforce Appendix D.2 strict allowlist (additionalProperties: false) per integrity-web-gate tool."""
    spec = TOOL_SCHEMAS.get(tool_name)
    if spec is None:
        raise CdpPolicyError(f"tool_not_allowed:{tool_name}")
    if not isinstance(args, dict):
        raise CdpPolicyError("tool_args_not_object")
    keys = set(args.keys())
    missing = spec["required"] - keys
    if missing:
        raise CdpPolicyError(f"missing_required_keys:{sorted(missing)}")
    extra = keys - spec["allowed"]
    if extra:
        raise CdpPolicyError(f"forbidden_keys:{sorted(extra)}")
    for k, expected in spec["must_equal"].items():
        if k in args and (type(args[k]) is not type(expected) or args[k] != expected):
            raise CdpPolicyError(f"bad_param_value:{k}")
    if tool_name == "web_fetch":
        for k in ("tier", "method", "respect_robots", "frame_untrusted"):
            if k not in args:
                raise CdpPolicyError(f"web_fetch_must_explicitly_set:{k}")
    if tool_name == "web_browser_inspect":
        for k in ("respect_robots", "headless", "network_include_body", "screenshot_include_base64"):
            if k not in args:
                raise CdpPolicyError(f"web_browser_inspect_must_explicitly_set:{k}")
        inc = args.get("include")
        if inc is not None:
            if not isinstance(inc, list) or not set(inc).issubset(_ALLOWED_INSPECT_INCLUDE):
                raise CdpPolicyError("forbidden_inspect_include")
    if "user_authenticated_session" in args and not isinstance(args["user_authenticated_session"], bool):
        raise CdpPolicyError("user_authenticated_session_must_be_bool")
    if "cdp_url" in args:
        _validate_loopback_cdp_url(args["cdp_url"])
    if tool_name == "web_browser_session":
        action = args.get("action")
        if action not in _ALLOWED_SESSION_ACTIONS:
            raise CdpPolicyError(f"forbidden_session_action:{action}")
        if action in ("navigate", "new_tab"):
            if not isinstance(args.get("url"), str):
                raise CdpPolicyError("session_nav_requires_url")
            validate_x_status_url(args["url"])


def validate_cdp_http_request(
    *,
    host_header: str,
    origin_header: str | None,
    auth_header: str | None,
    expected_token: str,
    path: str,
) -> None:
    """Enforce loopback Host, reject any Origin (even empty), verify token, and allowlist CDP path."""
    m = _LOOPBACK_HOST_RE.fullmatch(host_header)
    if m is None:
        raise CdpPolicyError("cdp_non_loopback_host")
    if m.group(1) is not None and not (1 <= int(m.group(1)) <= 65535):
        raise CdpPolicyError("cdp_bad_host_port")
    if origin_header is not None:
        raise CdpPolicyError("cdp_origin_header_forbidden")
    if not isinstance(expected_token, str) or len(expected_token) < _MIN_CDP_TOKEN_LEN or not expected_token.isascii():
        raise CdpPolicyError("cdp_expected_token_weak")
    expected_auth = f"Bearer {expected_token}"
    if not isinstance(auth_header, str) or not auth_header.isascii() or not hmac.compare_digest(auth_header, expected_auth):
        raise CdpPolicyError("cdp_bearer_token_invalid")
    if not isinstance(path, str) or any(tok in path for tok in ("%", "..", "//", "\\", "#")) or any(ord(ch) < 0x20 for ch in path):
        raise CdpPolicyError("cdp_http_path_malformed")
    path_only = path.split("?", 1)[0].lower()
    if any(path_only == p or path_only.startswith(p + "/") for p in _BLOCKED_HTTP_CDP_PATHS):
        raise CdpPolicyError(f"cdp_http_path_blocked:{path_only}")
    if not any(path_only.startswith(pfx) for pfx in _ALLOWED_HTTP_CDP_PREFIXES):
        raise CdpPolicyError(f"cdp_http_path_not_allowlisted:{path_only}")


def validate_x_status_url(url: str) -> None:
    if not isinstance(url, str) or not url or any(ord(ch) < 0x20 or ch in "\\#" for ch in url):
        raise CdpPolicyError("cdp_bad_x_url")
    p = urllib.parse.urlsplit(url)
    if (
        p.scheme.lower() != "https"
        or p.username is not None
        or p.password is not None
        or "@" in p.netloc
        or "#" in url
        or "?" in url
        or p.fragment
        or p.query
    ):
        raise CdpPolicyError("cdp_off_origin_navigate_blocked")
    try:
        port = p.port
    except ValueError as exc:
        raise CdpPolicyError("cdp_bad_port") from exc
    if port not in (None, 443):
        raise CdpPolicyError("cdp_bad_port")
    if (p.hostname or "").lower() not in ("x.com", "twitter.com"):
        raise CdpPolicyError("cdp_off_origin_navigate_blocked")
    if _X_STATUS_PATH_RE.fullmatch(p.path or "") is None:
        raise CdpPolicyError("cdp_x_path_not_allowlisted")


def filter_cdp_outgoing_request(msg: dict[str, Any]) -> dict[str, Any]:
    """Filter client -> Chrome CDP command: allow only read-only allowlist and X status navigation."""
    if not isinstance(msg, dict):
        raise CdpPolicyError("cdp_msg_not_object")
    method = str(msg.get("method", ""))
    if any(method.startswith(pfx) for pfx in _BLOCKED_CDP_PREFIXES):
        raise CdpPolicyError(f"cdp_method_blocked:{method}")
    if method not in _ALLOWED_CDP_METHODS:
        raise CdpPolicyError(f"cdp_method_not_allowlisted:{method}")
    params = msg.get("params")
    if params is not None and not isinstance(params, dict):
        raise CdpPolicyError("cdp_params_not_object")
    if method == "Page.navigate":
        if not isinstance(params, dict) or set(params.keys()) != {"url"}:
            raise CdpPolicyError("cdp_navigate_params_forbidden")
        validate_x_status_url(params["url"])
    return msg


def _scrub_obj_secrets(obj: Any, depth: int = 0) -> Any:
    if depth > _MAX_SCRUB_DEPTH:
        return "[DEPTH_TRUNCATED]"
    if isinstance(obj, dict):
        name_val = obj.get("name")
        if isinstance(name_val, str) and name_val.strip().lower() in _STRIP_HEADER_NAMES:
            return {"name": name_val, "value": "[REDACTED]"}
        out: dict[str, Any] = {}
        for k, v in obj.items():
            kl = str(k).strip().lower()
            if kl in _STRIP_HEADER_NAMES or kl in ("postdata", "postdataentries"):
                continue
            out[k] = _scrub_obj_secrets(v, depth + 1)
        return out
    if isinstance(obj, list):
        return [_scrub_obj_secrets(item, depth + 1) for item in obj]
    if isinstance(obj, str):
        return prewrite_scrub(obj)
    return obj


def filter_cdp_incoming_message(msg: dict[str, Any]) -> dict[str, Any] | None:
    """Drop Network.*ExtraInfo events and strip postData, cookies, auth headers, and secrets."""
    if not isinstance(msg, dict):
        return None
    method = msg.get("method")
    if isinstance(method, str) and method in _STRIPPED_EVENT_METHODS:
        return None
    return _scrub_obj_secrets(msg)


def kill_process_tree_win(pid: int, *, timeout_s: float = 5.0) -> int:
    """Safely terminate Chrome launcher PID tree using taskkill /PID <pid> /T /F (PS 5.1/Py3.12 safe)."""
    if pid <= 0:
        raise ValueError("invalid_pid")
    proc = subprocess.run(
        ["taskkill", "/PID", str(int(pid)), "/T", "/F"],
        shell=False,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        check=False,
    )
    return proc.returncode
