"""Strict expat XML parser, bounded HTMLParser, Snowflake UTC, and timezone helpers (spec v4.3 §3.0, §3.3)."""

from __future__ import annotations

from dataclasses import dataclass, field
import datetime
import email.utils
from html.parser import HTMLParser
import re
from xml.parsers import expat
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from constants import FUTURE_SKEW_CLAMP_S, INT64_MAX, NON_TSV_MAX_DECOMPRESSED, SNOWFLAKE_EPOCH_MS

_SNOWFLAKE_RE = re.compile(r"^\d{1,22}\Z")
_VOID_HTML_TAGS = frozenset(
    {"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr"}
)
_RAWTEXT_HTML_TAGS = frozenset(
    {"script", "style", "textarea", "title", "noembed", "xmp", "noframes", "plaintext", "noscript", "iframe"}
)


class SafeParseError(ValueError):
    """Raised on XXE/DTD violations, resource limit breaches, or malformed feeds."""


@dataclass
class FeedItem:
    title: str = ""
    link: str = ""
    published_raw: str = ""
    summary: str = ""
    _link_is_alternate: bool = False


def parse_rss_atom_strict(xml_bytes: bytes, *, max_items: int = 100) -> list[FeedItem]:
    """Parse RSS/Atom strictly with expat: direct-child scoping, inline text kept, no DTD/entities."""
    if len(xml_bytes) > NON_TSV_MAX_DECOMPRESSED:
        raise SafeParseError("xxe_guard:xml_too_large")
    try:
        xml_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise SafeParseError("xxe_guard:invalid_utf8") from exc

    parser = expat.ParserCreate("UTF-8")
    parser.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_NEVER)

    depth = 0
    nodes = 0
    stack: list[tuple[str, bool]] = []  # (local_name, is_item_root)
    item_depth: int | None = None
    cur: FeedItem | None = None
    active_field: str | None = None
    active_field_depth: int | None = None
    cur_buf: list[str] = []
    cur_buf_len = 0
    comment_len = 0
    items: list[FeedItem] = []

    def _abort(reason: str):
        raise SafeParseError(f"xxe_guard:{reason}")

    def _xml_decl(version: str | None, encoding: str | None, standalone: int) -> None:
        if encoding and encoding.upper() not in ("UTF-8", "UTF8"):
            _abort(f"bad_xml_encoding:{encoding}")

    def _split_local(name: str) -> tuple[str, str]:
        if "}" in name:
            ns, local = name.rsplit("}", 1)
            return ns.lower(), local.lower()
        if ":" in name:
            pfx, local = name.split(":", 1)
            return pfx.lower(), local.lower()
        return "", name.lower()

    def _start_elem(name: str, attrs: dict[str, str]) -> None:
        nonlocal depth, nodes, item_depth, cur, active_field, active_field_depth, cur_buf, cur_buf_len
        depth += 1
        nodes += 1
        if depth > 32:
            _abort("depth_exceeded")
        if nodes > 50_000:
            _abort("nodes_exceeded")
        if len(attrs) > 64:
            _abort("attrs_exceeded")
        for k, v in attrs.items():
            if len(k) + len(v) > 4096:
                _abort("attr_size_exceeded")
        ns, local = _split_local(name)
        is_std_ns = ns == "" or "atom" in ns or "purl.org/rss" in ns
        if cur is None and is_std_ns and local in ("item", "entry"):
            cur = FeedItem()
            item_depth = depth
            stack.append((local, True))
            return
        stack.append((local, False))
        if cur is not None and item_depth is not None and depth == item_depth + 1 and is_std_ns:
            if local == "link" and attrs.get("href"):
                rel = attrs.get("rel", "alternate").strip().lower()
                if rel == "alternate" and not cur._link_is_alternate:
                    cur.link = attrs["href"]
                    cur._link_is_alternate = True
                elif not rel and not cur.link:
                    cur.link = attrs["href"]
            elif local in ("title", "link", "pubdate", "published", "updated", "description", "summary", "content"):
                active_field = local
                active_field_depth = depth
                cur_buf = []
                cur_buf_len = 0

    def _char_data(data: str) -> None:
        nonlocal cur_buf_len
        if cur is None or active_field is None:
            return
        cur_buf_len += len(data)
        if cur_buf_len > 65536:
            _abort("text_node_exceeded")
        cur_buf.append(data)

    def _end_elem(name: str) -> None:
        nonlocal depth, item_depth, cur, active_field, active_field_depth, cur_buf, cur_buf_len
        if stack:
            _local, is_root = stack.pop()
        else:
            is_root = False
        if cur is not None and active_field is not None and depth == active_field_depth:
            text = "".join(cur_buf).strip()
            if active_field == "title" and not cur.title:
                cur.title = text
            elif active_field == "link" and text and not cur.link:
                cur.link = text
            elif active_field in ("pubdate", "published", "updated") and not cur.published_raw:
                cur.published_raw = text
            elif active_field in ("description", "summary", "content") and not cur.summary:
                cur.summary = text
            active_field = None
            active_field_depth = None
            cur_buf = []
            cur_buf_len = 0
        if is_root and cur is not None:
            if len(items) < max_items:
                items.append(cur)
            cur = None
            item_depth = None
        depth = max(0, depth - 1)

    def _comment(data: str) -> None:
        nonlocal comment_len
        comment_len += len(data)
        if comment_len > 16384:
            _abort("comment_exceeded")

    def _pi(target: str, data: str) -> None:
        nonlocal comment_len
        comment_len += len(target) + len(data)
        if comment_len > 16384:
            _abort("pi_exceeded")

    parser.XmlDeclHandler = _xml_decl
    parser.StartElementHandler = _start_elem
    parser.EndElementHandler = _end_elem
    parser.CharacterDataHandler = _char_data
    parser.CommentHandler = _comment
    parser.ProcessingInstructionHandler = _pi
    parser.StartDoctypeDeclHandler = lambda *a: _abort("doctype_forbidden")
    parser.EntityDeclHandler = lambda *a: _abort("entity_decl_forbidden")
    parser.UnparsedEntityDeclHandler = lambda *a: _abort("unparsed_entity_forbidden")
    parser.NotationDeclHandler = lambda *a: _abort("notation_forbidden")
    parser.ExternalEntityRefHandler = lambda *a: _abort("external_entity_forbidden")

    try:
        parser.Parse(xml_bytes, True)
    except SafeParseError:
        raise
    except expat.ExpatError as exc:
        raise SafeParseError(f"parse_error:expat:{exc}") from exc
    return items


@dataclass
class SafeHtmlResult:
    text: str
    links: list[str] = field(default_factory=list)
    times: list[str] = field(default_factory=list)


class _BoundedHtmlExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.stack: list[str] = []
        self.rawtext_tag: str | None = None
        self.text_parts: list[str] = []
        self.links: list[str] = []
        self.times: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if self.rawtext_tag is not None:
            return
        t = tag.lower()
        attr_map: dict[str, str] = {}
        for k, v in attrs[:64]:
            attr_map.setdefault(k.lower(), v or "")
        if t == "a" and attr_map.get("href"):
            self.links.append(attr_map["href"])
        if t == "time" and attr_map.get("datetime"):
            self.times.append(attr_map["datetime"])
        if t in _VOID_HTML_TAGS:
            return
        self.stack.append(t)
        if len(self.stack) > 64:
            raise SafeParseError("parse_error:html_depth_exceeded")
        if t in _RAWTEXT_HTML_TAGS:
            self.rawtext_tag = t

    def handle_endtag(self, tag: str) -> None:
        t = tag.lower()
        if self.rawtext_tag is not None:
            if t == self.rawtext_tag:
                self.rawtext_tag = None
                if self.stack and self.stack[-1] == t:
                    self.stack.pop()
            return
        if t not in self.stack:
            return
        while self.stack:
            top = self.stack.pop()
            if top == t:
                break

    def handle_data(self, data: str) -> None:
        if self.rawtext_tag is not None:
            return
        if data:
            self.text_parts.append(data)


def parse_html_safe(html_bytes: bytes) -> SafeHtmlResult:
    if len(html_bytes) > NON_TSV_MAX_DECOMPRESSED:
        raise SafeParseError("bomb_guard:html_too_large")
    text = html_bytes.decode("utf-8", errors="replace")
    parser = _BoundedHtmlExtractor()
    parser.feed(text)
    parser.close()
    return SafeHtmlResult(
        text=" ".join(part.strip() for part in parser.text_parts if part.strip()),
        links=parser.links,
        times=parser.times,
    )


def snowflake_to_utc(tweet_id: str, *, now_utc: datetime.datetime | None = None) -> datetime.datetime | None:
    if not isinstance(tweet_id, str) or _SNOWFLAKE_RE.fullmatch(tweet_id) is None:
        return None
    val = int(tweet_id)
    if val < (1 << 22) or val > INT64_MAX:
        return None
    epoch_ms = (val >> 22) + SNOWFLAKE_EPOCH_MS
    try:
        dt = datetime.datetime.fromtimestamp(epoch_ms / 1000.0, tz=datetime.timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None
    if now_utc is not None and (dt - now_utc).total_seconds() > FUTURE_SKEW_CLAMP_S:
        return None
    return dt


def parse_timestamp_utc(raw: str, *, default_tz: str = "UTC") -> tuple[datetime.datetime | None, str]:
    """Parse ISO-8601 or RFC-2822 timestamp safely with explicit source timezone handling."""
    s = (raw or "").strip()
    if not s:
        return None, default_tz
    try:
        tz: datetime.tzinfo = datetime.timezone.utc if default_tz.upper() == "UTC" else ZoneInfo(default_tz)
    except ZoneInfoNotFoundError:
        tz = datetime.timezone.utc
    try:
        iso = s[:-1] + "+00:00" if s.endswith(("Z", "z")) else s
        dt = datetime.datetime.fromisoformat(iso)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=tz)
        return dt.astimezone(datetime.timezone.utc), default_tz
    except (ValueError, OverflowError):
        pass
    try:
        dt = email.utils.parsedate_to_datetime(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=tz)
        return dt.astimezone(datetime.timezone.utc), default_tz
    except (TypeError, ValueError, OverflowError):
        return None, default_tz


def format_utc_iso(dt: datetime.datetime) -> str:
    return dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
