"""Static route-policy linter: regex AST anchor validator + GO-object path scope checker.

Pure functions, zero I/O, Python 3.10+ stdlib only.
"""

from __future__ import annotations

import re
from typing import Any

try:  # Python 3.11+
    import re._constants as _sc
    import re._parser as _sp
except ImportError:  # pragma: no cover
    import sre_constants as _sc  # type: ignore[no-redef]
    import sre_parse as _sp  # type: ignore[no-redef]

_PLACEHOLDER = re.compile(r"\{\{([A-Za-z_][A-Za-z0-9_]{0,40})\}\}")
_RENDER_TOKEN = re.compile(r"\$\{([A-Z][A-Z0-9_]{1,32})\}")
_WIN = re.compile(r"(?<![\w])[A-Za-z]:[\\/][A-Za-z0-9._+\-\\/]*")
_PATH = re.compile(r"(?<![\w.~=/\\-])~?/[A-Za-z0-9._+-]+(?:/[A-Za-z0-9._+-]+)*/?")
_START = {_sc.AT_BEGINNING: "^", _sc.AT_BEGINNING_STRING: "\\A"}
_END = {_sc.AT_END: "$", _sc.AT_END_STRING: "\\Z"}
_REPEATS = tuple(x for x in (_sc.MAX_REPEAT, _sc.MIN_REPEAT, getattr(_sc, "POSSESSIVE_REPEAT", None)) if x)
_ATOMIC = getattr(_sc, "ATOMIC_GROUP", None)
_WS = {9, 10, 11, 12, 13, 32}


def _is_start_anchor(item: Any) -> bool:
    op, av = item
    return op is _sc.AT and av in _START


def _ws_atom(item: Any) -> bool:
    op, av = item
    if op is _sc.LITERAL:
        return av in _WS
    if op is _sc.IN:
        return all((o is _sc.CATEGORY and a is _sc.CATEGORY_SPACE) or (o is _sc.LITERAL and a in _WS) for o, a in av)
    return False


def _is_ws_only(item: Any) -> bool:
    op, av = item
    if op is _sc.AT and av in _END:
        return True
    if op is _sc.LITERAL and av in _WS:
        return True
    if op in _REPEATS and av[0] == 0:
        return all(_ws_atom(x) for x in av[2])
    return False


def _walk(seq: Any, at_start: bool, at_end: bool, mline: bool, out: list[str]) -> None:
    items = list(seq)
    for i, item in enumerate(items):
        op, av = item
        s_ok = at_start and all(_is_start_anchor(x) for x in items[:i])
        e_ok = at_end and all(_is_ws_only(x) for x in items[i + 1 :])
        if op is _sc.AT:
            if av in _START and not s_ok and (av is _sc.AT_BEGINNING_STRING or not mline):
                out.append(_START[av])
            elif av in _END and not e_ok and (av is _sc.AT_END_STRING or not mline):
                out.append(_END[av])
        elif op is _sc.BRANCH:
            for alt in av[1]:
                _walk(alt, s_ok, e_ok, mline, out)
        elif op is _sc.SUBPATTERN:
            add, dele = av[1], av[2]
            _walk(av[-1], s_ok, e_ok, (mline or bool(add & re.MULTILINE)) and not (dele & re.MULTILINE), out)
        elif _ATOMIC is not None and op is _ATOMIC:
            _walk(av, s_ok, e_ok, mline, out)
        elif op in _REPEATS:
            _walk(av[2], False, False, mline, out)
        elif op in (_sc.ASSERT, _sc.ASSERT_NOT):
            direction, sub = av
            _walk(sub, s_ok, True, mline, out) if direction == 1 else _walk(sub, False, False, mline, out)
        elif op is _sc.GROUPREF_EXISTS:
            for sub in av[1:]:
                if sub is not None:
                    _walk(sub, False, False, mline, out)


def expect_anchor_why(pattern: str) -> str | None:
    """Return error explanation if an `expect` regex contains unreachable anchors, else None."""
    filled = _RENDER_TOKEN.sub("X", _PLACEHOLDER.sub("X", pattern))
    try:
        parsed = _sp.parse(filled)
    except re.error as exc:
        return f"invalid regex syntax: {exc}"
    bad: list[str] = []
    _walk(parsed, True, True, bool(parsed.state.flags & re.MULTILINE), bad)
    if not bad:
        return None
    return (
        f"'{''.join(sorted(set(bad)))}' inside expect cannot be at the start/end of full output "
        "(re.search without re.MULTILINE): add (?m), move anchor to ends, or escape literal \\$"
    )


def expect_anchor_errors(route: dict[str, Any]) -> list[str]:
    errs: list[str] = []
    for key, steps in route.items():
        if not isinstance(steps, list):
            continue
        for i, step in enumerate(steps):
            if isinstance(step, dict) and isinstance(step.get("expect"), str) and step["expect"]:
                why = expect_anchor_why(step["expect"])
                if why:
                    errs.append(f"{key}[{i}].expect: {why}")
    return errs


def _norm(p: str) -> str:
    p = p.replace("\\", "/")
    if re.match(r"[A-Za-z]:/", p):
        p = p[0].lower() + p[1:]
    p = re.sub(r"/{2,}", "/", p).rstrip("./")
    return p or "/"


def _paths(text: str) -> list[str]:
    text = (text or "").replace("${USER_HOME}", "~")
    out = [_norm(m.group(0)) for m in _WIN.finditer(text)]
    rest = _WIN.sub(" ", text)
    out += [_norm(m.group(0)) for m in _PATH.finditer(rest)]
    return [p for p in out if p not in ("/", "~")]


def _segs(p: str) -> list[str]:
    return [s for s in p.split("/") if s]


def _related(p: str, t: str) -> bool:
    return t == p or t.startswith(p + "/") or p.startswith(t + "/")


def _same_root(p: str, t: str) -> bool:
    a, b = _segs(p), _segs(t)
    return len(a) >= 2 and len(b) >= 2 and a[:2] == b[:2]


def go_object_path_check(
    approved_object: str,
    target: str,
    values: dict[str, Any] | None = None,
) -> tuple[str | None, str]:
    """Compare owner-approved GO path against route target path -> (None|'WARN'|'FAIL', why)."""
    filled = _PLACEHOLDER.sub(lambda m: str((values or {}).get(m.group(1), m.group(0))), str(target or ""))
    have = _paths(filled)
    warns: list[str] = []
    for p in _paths(approved_object):
        if any(_related(p, t) for t in have):
            continue
        near = [t for t in have if _same_root(p, t)]
        if near:
            return (
                "FAIL",
                f"approved object names {p}, but route target names {near[0]} under same root: '{filled[:140]}'",
            )
        warns.append(p)
    if warns:
        suffix = "" if have else " (target names no path)"
        return "WARN", f"approved path(s) {', '.join(warns)} not in target '{filled[:120]}'{suffix}"
    return None, ""
