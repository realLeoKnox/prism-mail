import base64
import email
from email import policy
from email.message import EmailMessage
from email.utils import parsedate_to_datetime, parseaddr, getaddresses, formataddr, format_datetime, make_msgid
import hashlib
import html
from html.parser import HTMLParser
import imaplib
import io
import ipaddress
import json
import mimetypes
import os
import re
import secrets
import shutil
import smtplib
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from urllib.parse import quote, urlsplit

if "ID" not in imaplib.Commands:
    imaplib.Commands["ID"] = ("NONAUTH", "AUTH", "SELECTED")
import contextlib
from datetime import datetime, timezone, timedelta
from typing import Optional, List, Dict, Any
from fastapi import FastAPI, Depends, HTTPException, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, RedirectResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from sqlalchemy.exc import IntegrityError
from sqlalchemy import func, or_
from starlette.routing import Route

from agent_sanitizer import (
    clean_html_to_visible_text,
    extract_visible_links,
    resolve_safe_mail_text,
    strip_invisible_chars,
)
from database import (
    DATA_DIR, SessionLocal, init_db, User, Domain, Mailbox,
    MailboxGroup, MailboxLabel, MailboxLabelMapping, Mail, Tag,
    UserDomainGrant, MailboxHistory, SendIdentity,
)
from send_identity import (
    CHANNEL_DEFAULT_PROVIDER,
    OAUTH2_CHANNELS,
    ChannelNotImplementedError,
    dispatch_send,
    find_oauth2_identity_by_address,
    identity_for_mailbox,
    identity_for_row,
    list_identities,
    resolve_identity,
)
from auth_portal import (
    register_auth_middleware_and_routes,
    get_active_ui_prefs,
    get_agent_policy,
    get_admin_cap,
    get_current_user_id,
    get_primary_admin,
    get_user_accessible_mailbox_ids,
    get_user_temp_grants,
    is_user_admin,
    normalize_agent_policy,
    compute_effective_agent_policy,
    owned_mailbox_filter,
    owned_user_id_filter,
    require_admin_user,
    require_current_user,
)
from multi_user import (
    create_temp_mailbox_for_user,
    record_mailbox_history,
    register_multi_user_routes,
    sweep_expired_temp_mailboxes,
    _map_temp_error,
)
from mcp_server import (
    execute_create_draft,
    execute_triage_mails,
    mcp_asgi_app,
    mcp_lifespan_context,
    write_agent_audit_log,
)
from push_outbox import (
    enqueue_push_for_mail,
    push_status,
    push_worker_loop,
    retry_failed_push,
)

VMAIL_DIR = os.environ.get("PRISM_VMAIL_DIR", "/var/vmail")
POSTFIX_VMAILBOX = os.environ.get("PRISM_POSTFIX_VMAILBOX", "/etc/postfix/vmailbox")
POSTFIX_VIRTUAL = os.environ.get("PRISM_POSTFIX_VIRTUAL", "/etc/postfix/virtual")
DOVECOT_USERS = os.environ.get("PRISM_DOVECOT_USERS", "/etc/dovecot/users")
STANDARD_DOMAIN_ALIASES = ("postmaster", "abuse", "root")
ATTACHMENT_CACHE_DIR = os.environ.get(
    "PRISM_ATTACHMENT_CACHE_DIR",
    os.path.join(DATA_DIR, "attachments_cache"),
)
os.makedirs(ATTACHMENT_CACHE_DIR, exist_ok=True)
try:
    os.chmod(ATTACHMENT_CACHE_DIR, 0o700)
except Exception:
    pass

init_db()


@contextlib.asynccontextmanager
async def _app_lifespan(application: FastAPI):
    _run_initial_local_bootstrap_once()
    _start_background_imap_daemon_once()
    _start_background_push_worker_once()
    async with mcp_lifespan_context():
        yield


app = FastAPI(
    title="PrismMail",
    description="Multi-domain self-hosted mail workstation, external IMAP/SMTP bridge, Agent REST API, and Native MCP Server",
    version="3.1.0",
    lifespan=_app_lifespan,
)

register_auth_middleware_and_routes(app)

_cors_origins = [
    o.strip()
    for o in os.environ.get("PRISM_CORS_ORIGINS", "").split(",")
    if o.strip()
]


class _NonMcpCORSMiddleware:
    """Apply credentialed CORS only to Web/REST routes; strictly exclude `/mcp`, `/oauth`, and `/.well-known`."""

    def __init__(self, inner_app, **cors_kwargs):
        self.raw_app = inner_app
        self.cors_app = CORSMiddleware(inner_app, **cors_kwargs)

    async def __call__(self, scope, receive, send):
        if scope.get("type") == "http":
            path = scope.get("path", "")
            if (
                path == "/mcp"
                or path.startswith("/mcp/")
                or path == "/oauth"
                or path.startswith("/oauth/")
                or path.startswith("/.well-known/")
            ):
                await self.raw_app(scope, receive, send)
                return
        await self.cors_app(scope, receive, send)


app.add_middleware(
    _NonMcpCORSMiddleware,
    allow_origins=_cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount exact `/mcp` and `/mcp/` directly via Starlette Route + raw ASGI app (zero 307 redirect)
app.router.routes.insert(0, Route("/mcp", endpoint=mcp_asgi_app))
app.router.routes.insert(1, Route("/mcp/", endpoint=mcp_asgi_app))

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# ----------------- CONTENT & METADATA EXTRACTION HELPERS -----------------
_HTML_SKIP_TAGS = {"script", "style", "head", "title", "svg", "noscript", "template"}
_HTML_BLOCK_TAGS = {"p", "div", "tr", "li", "h1", "h2", "h3", "h4", "h5", "h6", "blockquote", "section", "article", "header", "footer", "hr"}
_HTML_SCOPE_BARRIER_TAGS = {
    "div", "p", "table", "thead", "tbody", "tfoot", "tr", "td", "th",
    "section", "article", "aside", "main", "nav", "header", "footer",
    "blockquote", "ul", "ol", "li", "dl", "dt", "dd", "details", "summary",
    "figure", "figcaption", "form", "fieldset", "pre",
    "h1", "h2", "h3", "h4", "h5", "h6",
}
_HTML_VOID_TAGS = {"br", "hr", "img", "input", "meta", "link", "area", "base", "col", "embed", "param", "source", "track", "wbr"}
_CSS_HEX_ESCAPE_RE = re.compile(r"\\([0-9a-fA-F]{1,6})(?:\r\n|[ \t\r\n\f])?")
_CSS_CHAR_ESCAPE_RE = re.compile(r"\\([^\r\n\f0-9a-fA-F])")
_HIDDEN_STYLE_RE = re.compile(
    r"(?:"
    r"display\s*:\s*none\b"
    r"|visibility\s*:\s*(?:hidden|collapse)\b"
    r"|opacity\s*:\s*(?:0+(?:\.0+)?|\.0+)%?(?![0-9.])"
    r"|font-size\s*:\s*(?:0+(?:\.0+)?|\.0+)(?:px|pt|em|rem|%|vw|vh|vmin|vmax|ch|ex)?(?![0-9.a-zA-Z])"
    r"|max-height\s*:\s*(?:0+(?:\.0+)?|\.0+)(?:px|pt|em|rem|%|vh)?(?![0-9.a-zA-Z])"
    r"|clip-path\s*:\s*inset\(\s*100%"
    r"|clip\s*:\s*rect\(\s*0(?:px)?\s*,\s*0(?:px)?\s*,\s*0(?:px)?\s*,\s*0(?:px)?\s*\)"
    r"|transform\s*:\s*scale\(\s*0(?:\.0+)?\s*\)"
    r"|color\s*:\s*transparent\b"
    r")",
    re.IGNORECASE,
)
_ZERO_HEIGHT_RE = re.compile(
    r"(?:^|;)\s*height\s*:\s*(?:0+(?:\.0+)?|\.0+)(?:px|pt|em|rem|%|vh)?(?![0-9.a-zA-Z])",
    re.IGNORECASE,
)
_OVERFLOW_HIDDEN_RE = re.compile(r"overflow(?:-y)?\s*:\s*hidden\b", re.IGNORECASE)
_MAX_ENDTAG_SCAN = 32


def _normalize_css_style(raw_style: str) -> str:
    if not raw_style:
        return ""
    s = re.sub(r"/\*.*?\*/", "", raw_style, flags=re.DOTALL)

    def _hex_repl(m: re.Match) -> str:
        cp = int(m.group(1), 16)
        if cp == 0 or cp > 0x10FFFF or (0xD800 <= cp <= 0xDFFF):
            return "\uFFFD"
        return chr(cp)

    s = _CSS_HEX_ESCAPE_RE.sub(_hex_repl, s)
    s = _CSS_CHAR_ESCAPE_RE.sub(r"\1", s)
    return re.sub(r"/\*.*?\*/", "", s, flags=re.DOTALL)


def _is_hidden_element(attrs: List[tuple]) -> bool:
    for k, v in attrs:
        key = (k or "").lower()
        val = (v or "").strip()
        if key == "hidden":
            return True
        if key == "aria-hidden" and val.lower() == "true":
            return True
        if key == "style":
            clean_style = _normalize_css_style(val)
            if _HIDDEN_STYLE_RE.search(clean_style):
                return True
            if _ZERO_HEIGHT_RE.search(clean_style) and _OVERFLOW_HIDDEN_RE.search(clean_style):
                return True
    return False


class _SafeMailTextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: List[str] = []
        self._tag_stack: List[tuple[str, bool]] = []
        self._skip_depth: int = 0

    def handle_starttag(self, tag: str, attrs: List[tuple]) -> None:
        t = (tag or "").lower()
        if t == "br":
            if self._skip_depth == 0:
                self.parts.append("\n")
            return
        if t in _HTML_VOID_TAGS:
            return
        should_skip = (t in _HTML_SKIP_TAGS) or _is_hidden_element(attrs)
        self._tag_stack.append((t, should_skip))
        if should_skip:
            self._skip_depth += 1
        elif t in _HTML_BLOCK_TAGS and self._skip_depth == 0:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        t = (tag or "").lower()
        if t in _HTML_VOID_TAGS or not self._tag_stack:
            return
        min_idx = max(0, len(self._tag_stack) - _MAX_ENDTAG_SCAN)
        is_inline_close = (t not in _HTML_SCOPE_BARRIER_TAGS) and (t not in _HTML_SKIP_TAGS)
        for idx in range(len(self._tag_stack) - 1, min_idx - 1, -1):
            stack_tag, stack_skipped = self._tag_stack[idx]
            if stack_tag == t:
                popped = self._tag_stack[idx:]
                del self._tag_stack[idx:]
                for _, was_skipped in popped:
                    if was_skipped and self._skip_depth > 0:
                        self._skip_depth -= 1
                break
            if stack_tag in _HTML_SKIP_TAGS:
                break
            if is_inline_close and stack_tag in _HTML_SCOPE_BARRIER_TAGS:
                break
            if stack_skipped and stack_tag in _HTML_SCOPE_BARRIER_TAGS:
                break
        if t in _HTML_BLOCK_TAGS and self._skip_depth == 0:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0 and data:
            self.parts.append(data)


def html_to_plain_text(html_content: str) -> str:
    """Convert raw HTML email body into clean, visible plain text via global agent_sanitizer."""
    return clean_html_to_visible_text(html_content)

def build_clean_preview(body_text: str, body_html: str, max_len: int = 140) -> str:
    """Generate a single-line clean preview string without HTML tags or cloaked/invisible text."""
    source, _ = resolve_safe_mail_text(body_html, body_text)
    if not source:
        raw = strip_invisible_chars((body_text or "").strip())
        source = html_to_plain_text(raw) if raw.lstrip().startswith("<") else raw
    single_line = re.sub(r"\s+", " ", source).strip()
    return single_line[:max_len]

def format_attachment_size(size_bytes: int) -> str:
    if size_bytes >= 1024 * 1024:
        return f"{size_bytes / (1024 * 1024):.1f} MB"
    return f"{max(1, round(size_bytes / 1024))} KB"


def _sanitize_attachment_filename(raw_name: Optional[str], idx: int) -> str:
    cleaned = re.sub(r"[\x00-\x1f\x7f]+", "_", str(raw_name or "").strip())
    cleaned = cleaned.replace("\\", "/")
    if len(cleaned) >= 2 and cleaned[1] == ":" and cleaned[0].isalpha():
        cleaned = cleaned[2:]
    base = os.path.basename(cleaned).strip()
    if not base or base in (".", ".."):
        return f"attachment_{idx}"
    return base


def iter_mime_attachments(msg) -> List[Dict[str, Any]]:
    """Walk an EmailMessage and return ordered attachment dicts including raw bytes."""
    found: List[Dict[str, Any]] = []
    if not msg or not msg.is_multipart():
        return found
    try:
        for part in msg.walk():
            if part.is_multipart():
                continue
            disp = str(part.get_content_disposition() or "").strip().lower()
            raw_filename = part.get_filename()
            if raw_filename or disp == "attachment":
                try:
                    raw_bytes = part.get_payload(decode=True) or b""
                    idx = len(found)
                    safe_name = _sanitize_attachment_filename(raw_filename, idx)
                    ctype = part.get_content_type() or mimetypes.guess_type(safe_name)[0] or "application/octet-stream"
                    if ctype == "application/octet-stream":
                        guessed = mimetypes.guess_type(safe_name)[0]
                        if guessed:
                            ctype = guessed
                    size_bytes = len(raw_bytes)
                    found.append({
                        "index": idx,
                        "name": safe_name,
                        "content_type": ctype,
                        "size_bytes": size_bytes,
                        "size": format_attachment_size(size_bytes),
                        "content_id": str(part.get("Content-ID", "") or "").strip("<> "),
                        "raw_bytes": raw_bytes,
                    })
                except Exception:
                    pass
    except Exception:
        pass
    return found


def enrich_mail_attachments(mail_id: int, raw_list: Optional[List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    """Attach index and Web / Agent download URLs to every attachment metadata entry."""
    if not raw_list:
        return []
    enriched: List[Dict[str, Any]] = []
    for idx, item in enumerate(raw_list):
        if not isinstance(item, dict):
            continue
        att_idx = int(item.get("index", idx))
        name = str(item.get("name") or f"attachment_{att_idx}")
        ctype = str(item.get("content_type") or mimetypes.guess_type(name)[0] or "application/octet-stream")
        entry: Dict[str, Any] = {
            "index": att_idx,
            "name": name,
            "content_type": ctype,
            "size": item.get("size") or (format_attachment_size(int(item["size_bytes"])) if item.get("size_bytes") is not None else "1 KB"),
            "download_url": f"/api/mails/{mail_id}/attachments/{att_idx}",
            "inline_url": f"/api/mails/{mail_id}/attachments/{att_idx}?inline=1",
            "agent_download_url": f"/api/agent/mails/{mail_id}/attachments/{att_idx}",
        }
        if item.get("size_bytes") is not None:
            entry["size_bytes"] = int(item["size_bytes"])
        enriched.append(entry)
    return enriched


MAX_PDF_EXTRACT_BYTES = 20 * 1024 * 1024


def extract_attachment_text_preview(raw_bytes: bytes, content_type: str, filename: str, max_chars: int = 12000) -> Optional[str]:
    """Extract clean plain text from text/csv/json/html/xml or PDF attachments for AI Agents."""
    if not raw_bytes:
        return ""
    if len(raw_bytes) > MAX_PDF_EXTRACT_BYTES:
        return None
    low_name = (filename or "").lower()
    low_ct = (content_type or "").lower()

    # PDF extraction
    if low_ct == "application/pdf" or low_name.endswith(".pdf"):
        try:
            from pypdf import PdfReader
            reader = PdfReader(io.BytesIO(raw_bytes))
            pages_txt = []
            for page in reader.pages[:30]:
                t = (page.extract_text() or "").strip()
                if t:
                    pages_txt.append(t)
            joined = "\n\n".join(pages_txt).strip()
            return joined[:max_chars]
        except Exception:
            return None

    text_exts = (".txt", ".md", ".csv", ".tsv", ".json", ".xml", ".yaml", ".yml", ".log", ".html", ".htm", ".ics")
    is_text_like = (
        low_ct.startswith("text/")
        or low_ct in ("application/json", "application/xml", "application/csv")
        or low_name.endswith(text_exts)
    )
    if not is_text_like:
        return None

    decoded = None
    for enc in ("utf-8", "utf-8-sig", "gb18030", "latin-1"):
        try:
            decoded = raw_bytes.decode(enc)
            break
        except Exception:
            continue
    if decoded is None:
        return None
    if low_ct == "text/html" or low_name.endswith((".html", ".htm")):
        decoded = html_to_plain_text(decoded)
    return decoded.strip()[:max_chars]


def extract_mime_bodies_and_attachments(msg) -> tuple[str, str, List[Dict[str, Any]]]:
    """Extract both text/plain and text/html bodies plus attachment metadata from an EmailMessage."""
    plain_parts: List[str] = []
    html_parts: List[str] = []
    attachments: List[Dict[str, Any]] = [
        {
            "index": a["index"],
            "name": a["name"],
            "content_type": a["content_type"],
            "size": a["size"],
            "size_bytes": a["size_bytes"],
        }
        for a in iter_mime_attachments(msg)
    ]

    try:
        if msg.is_multipart():
            for part in msg.walk():
                if part.is_multipart():
                    continue
                ctype = part.get_content_type()
                disp = str(part.get_content_disposition() or "").strip().lower()
                filename = part.get_filename()
                if filename or disp == "attachment":
                    continue

                if ctype == "text/plain":
                    try:
                        plain_parts.append(part.get_content())
                    except Exception:
                        payload = part.get_payload(decode=True)
                        if payload:
                            plain_parts.append(payload.decode("utf-8", errors="ignore"))
                elif ctype == "text/html":
                    try:
                        html_parts.append(part.get_content())
                    except Exception:
                        payload = part.get_payload(decode=True)
                        if payload:
                            html_parts.append(payload.decode("utf-8", errors="ignore"))
        else:
            ctype = msg.get_content_type()
            try:
                content = msg.get_content()
            except Exception:
                payload = msg.get_payload(decode=True)
                content = payload.decode("utf-8", errors="ignore") if payload else ""
            if ctype == "text/html":
                html_parts.append(content)
            else:
                plain_parts.append(content)
    except Exception:
        pass

    body_html = "\n".join(p for p in html_parts if isinstance(p, str)).strip()
    body_text = "\n".join(p for p in plain_parts if isinstance(p, str)).strip()
    if not body_text and body_html:
        body_text = html_to_plain_text(body_html)

    return body_text, body_html, attachments

def extract_verification_codes(subject: str, body_text: str) -> List[str]:
    """Extract likely OTP / verification codes from subject and plain text body."""
    combined = f"{(subject or '')[:2000]}\n{(body_text or '')[:200_000]}"
    has_keyword = bool(re.search(
        r"(验证码|验证代码|登录代码|安全码|动态码|确认码|code|otp|verification|passcode|pin|token)",
        combined, re.IGNORECASE
    ))
    codes: List[str] = []
    seen: set[str] = set()

    # 1. Contextual match near verification keywords
    ctx_patterns = [
        r"(?:验证码|代码|安全码|动态码|确认码|verification\s*code|login\s*code|security\s*code|passcode|otp|code)[^0-9A-Za-z]{0,25}([0-9]{4,8}|[0-9]{3}-[0-9]{3}|[A-Z0-9]{6,8})\b",
        r"\b([0-9]{6})\b(?=[^0-9]{0,30}(?:是您的|为您的|验证码|代码|分钟内有效|minutes|expire))"
    ]
    for pat in ctx_patterns:
        for m in re.finditer(pat, combined, re.IGNORECASE):
            c = m.group(1).strip()
            if c and c not in seen and not re.match(r"^20[2-3][0-9]$", c):
                seen.add(c)
                codes.append(c)
                if len(codes) >= 5:
                    return codes

    # 2. Standalone 6-digit or 4-8 digit codes if email has verification keywords
    if has_keyword:
        for m in re.finditer(r"\b(\d{4,8})\b", combined):
            c = m.group(1)
            # Exclude years like 2024..2029
            if re.match(r"^(19\d\d|20[0-3]\d)$", c):
                continue
            if c not in seen:
                seen.add(c)
                codes.append(c)
                if len(codes) >= 5:
                    return codes

    return codes[:5]

# ----------------- ORIGINAL RECIPIENT CLASSIFICATION -----------------
# 转发聚合场景：各邮箱转发到枢纽箱，靠原始收件人分类。转发邮件的 To 头完整保留，
# Delivered-To 形成转发链（每跳在顶部 prepend），X-Original-To 为兜底。
# 解析优先级：To/Cc（排除枢纽自身）→ Delivered-To 链（排除枢纽，取链尾即最早一跳）
# → X-Original-To（排除枢纽）→ 仅剩枢纽地址时回退枢纽本身（直投邮件归枢纽域）。
# 解析失败一律留空，绝不抛错阻断入库。

def _normalize_email_address(raw: Any) -> str:
    """Normalize a bare address to lowercase, or return '' when not a plausible address."""
    try:
        addr = str(raw or "").strip().strip("<>").strip().strip(",;").strip()
    except Exception:
        return ""
    addr = addr.lower()
    if not addr or len(addr) > 254 or addr.count("@") != 1:
        return ""
    local, domain = addr.split("@", 1)
    domain = domain.rstrip(".")
    if not local or local.startswith(".") or local.endswith("."):
        return ""
    if any(ch.isspace() or ch in '()<>[]:;,"\\' for ch in local):
        return ""
    if not domain or len(domain) > 253:
        return ""
    for label in domain.split("."):
        if not label or len(label) > 63 or label.startswith("-") or label.endswith("-"):
            return ""
        if not all(ch.isalnum() or ch == "-" for ch in label):
            return ""
    return f"{local}@{domain}"


def _extract_addresses_from_values(values: List[Any]) -> List[str]:
    """Extract normalized addresses from raw header values, order-preserving, deduped.

    Handles 'Name <addr>', multi-address lists and GitHub-style notification
    addresses; falls back to a regex scan for malformed values getaddresses
    cannot parse. Unparseable values (e.g. undisclosed-recipients) yield nothing.
    """
    found: List[str] = []
    seen: set[str] = set()
    for value in values or []:
        if value is None:
            continue
        text = str(value).strip()
        if not text:
            continue
        candidates: List[str] = []
        try:
            candidates = [addr for _name, addr in getaddresses([text])]
        except Exception:
            candidates = []
        normalized = [a for a in (_normalize_email_address(c) for c in candidates) if a]
        if not normalized:
            for m in re.finditer(r"[^\s<>,;()\[\]]+@[^\s<>,;()\[\]]+", text):
                addr = _normalize_email_address(m.group(0).rstrip("."))
                if addr:
                    normalized.append(addr)
        for addr in normalized:
            if addr not in seen:
                seen.add(addr)
                found.append(addr)
    return found


def _header_values(msg: Any, name: str) -> List[str]:
    try:
        raw_values = msg.get_all(name, []) or []
    except Exception:
        return []
    values: List[str] = []
    for raw in raw_values:
        try:
            values.append(str(raw))
        except Exception:
            continue
    return values


def _recipient_tuple(address: str) -> tuple[str, str]:
    if not address:
        return ("", "")
    return (address, address.rsplit("@", 1)[1])


def extract_original_recipient(msg: Any, mailbox_address: str = "") -> tuple[str, str]:
    """Return (recipient_address, recipient_domain) for an incoming message.

    mailbox_address is the hub mailbox the message landed in; it is excluded
    when looking for the original recipient so forwarded mail classifies by
    its pre-forward address. Direct mail addressed only to the hub falls back
    to the hub address itself. Returns ('', '') when nothing parses.
    """
    hub = _normalize_email_address(mailbox_address)
    hub_fallback = ""
    try:
        # 1) To / Cc — forwarding preserves the original To header verbatim.
        to_cc = _extract_addresses_from_values(
            _header_values(msg, "To") + _header_values(msg, "Cc")
        )
        non_hub = [a for a in to_cc if a != hub]
        if non_hub:
            return _recipient_tuple(non_hub[0])
        if to_cc:
            hub_fallback = to_cc[0]

        # 2) Delivered-To chain — each hop prepends, so the last non-hub entry
        #    is the earliest (original) delivery address.
        delivered = _extract_addresses_from_values(_header_values(msg, "Delivered-To"))
        non_hub = [a for a in delivered if a != hub]
        if non_hub:
            return _recipient_tuple(non_hub[-1])
        if delivered and not hub_fallback:
            hub_fallback = delivered[0]

        # 3) X-Original-To — set by the final MTA, same chain convention.
        x_original = _extract_addresses_from_values(_header_values(msg, "X-Original-To"))
        non_hub = [a for a in x_original if a != hub]
        if non_hub:
            return _recipient_tuple(non_hub[-1])
        if x_original and not hub_fallback:
            hub_fallback = x_original[0]
    except Exception:
        return ("", "")
    return _recipient_tuple(hub_fallback)


def parse_original_recipient_from_string(
    value: Any, mailbox_address: str = ""
) -> tuple[str, str]:
    """Parse a stored recipient string (backfill path; only the To header survives)."""
    hub = _normalize_email_address(mailbox_address)
    addresses = _extract_addresses_from_values([value])
    non_hub = [a for a in addresses if a != hub]
    if non_hub:
        return _recipient_tuple(non_hub[0])
    if addresses:
        return _recipient_tuple(addresses[0])
    return ("", "")


def recipient_classification_tags(address: str, domain: str) -> List[str]:
    address = _normalize_email_address(address)
    domain = (domain or "").strip().lower() or (
        address.rsplit("@", 1)[1] if address else ""
    )
    if not address or not domain:
        return []
    return [f"域:{domain}", f"收件人:{address}"]


def _merge_tags(existing: List[str], extra: List[str]) -> List[str]:
    merged: List[str] = []
    seen: set[str] = set()
    for tag in list(existing or []) + list(extra or []):
        clean = str(tag or "").strip()
        if clean and clean not in seen:
            seen.add(clean)
            merged.append(clean)
    return merged


def _safe_mail_tags(mail: Mail) -> List[str]:
    try:
        tags = mail.tags
    except Exception:
        return []
    return tags if isinstance(tags, list) else []


def backfill_recipient_classification(db: Session) -> int:
    """Idempotently backfill recipient_address/domain + classification tags.

    Parses the stored recipient field (the original To header) for received
    mail (sent/drafts excluded — their recipient is the other party, not a
    classification identity). Existing non-empty fields are never overwritten;
    missing tags are merged without duplication, so re-running is a no-op.
    Returns the number of rows updated.
    """
    updated = 0
    last_id = 0
    while True:
        # Lightweight columns only — never hydrate body blobs for a startup scan.
        rows = (
            db.query(
                Mail.id,
                Mail.recipient,
                Mail.recipient_address,
                Mail.recipient_domain,
                Mail.tags_json,
                Mailbox.address,
            )
            .outerjoin(Mailbox, Mail.mailbox_id == Mailbox.id)
            .filter(
                Mail.id > last_id,
                Mail.is_deleted == False,
                Mail.folder.notin_(["sent", "drafts"]),
            )
            .order_by(Mail.id.asc())
            .limit(500)
            .all()
        )
        if not rows:
            break
        batch_changed = False
        for mail_id, recipient, stored_address, stored_domain, tags_json, mailbox_address in rows:
            last_id = mail_id
            address = _normalize_email_address(stored_address)
            domain = (stored_domain or "").strip().lower()
            if not address:
                parsed_address, parsed_domain = parse_original_recipient_from_string(
                    recipient, mailbox_address or ""
                )
                address = parsed_address
                if not domain:
                    domain = parsed_domain
            if address and not domain:
                domain = address.rsplit("@", 1)[1]
            if not address:
                continue
            try:
                existing_tags = json.loads(tags_json) if tags_json else []
                if not isinstance(existing_tags, list):
                    existing_tags = []
            except Exception:
                existing_tags = []
            merged_tags = _merge_tags(
                existing_tags, recipient_classification_tags(address, domain)
            )
            changes: Dict[str, Any] = {}
            if (stored_address or "") != address:
                changes[Mail.recipient_address] = address
            if (stored_domain or "") != domain:
                changes[Mail.recipient_domain] = domain
            if merged_tags != existing_tags:
                changes[Mail.tags_json] = json.dumps(merged_tags, ensure_ascii=False)
            if changes:
                db.query(Mail).filter(Mail.id == mail_id).update(
                    changes, synchronize_session="fetch"
                )
                updated += 1
                batch_changed = True
        if batch_changed:
            db.commit()
        else:
            db.rollback()
    return updated


def extract_links(body_text: str, body_html: str) -> List[str]:
    """Extract actionable URLs strictly from visible DOM elements and visible text."""
    return extract_visible_links(body_html, fallback_text=body_text, limit=20)

DEFAULT_AGENT_CODE_WINDOW_MINUTES = 30
MAX_AGENT_CODE_SCAN = 100
_NON_AUTH_LINK_RE = re.compile(
    r"(unsubscribe|opt[-_]?out|email[-_]?preferences|manage[-_]?preferences|privacy[-_]?policy|terms[-_]?of[-_]?service)",
    re.IGNORECASE,
)
_HIGH_CONF_AUTH_URL_RE = re.compile(
    r"(verify|verification|confirm|confirmation|activate|activation|magic[-_]?link|/magic/|callback|reset[-_]?password|forgot[-_]?password|invite|invitation|validate|[?&](?:token|code|key|ticket|otp|magic|hash|sig|signature|auth|nonce|code_challenge)=|/(?:auth|login|signin|sign-in|sso)/[A-Za-z0-9._-]{8,})",
    re.IGNORECASE,
)
_WEAK_AUTH_URL_RE = re.compile(
    r"(login|signin|sign-in|auth|reset|password|approve|sso)",
    re.IGNORECASE,
)
_AUTH_INTENT_TEXT_RE = re.compile(
    r"(验证链接|激活链接|登录链接|确认链接|魔术链接|验证您的|激活账号|确认邮箱|完成注册|重置密码|点击.{0,12}(?:登录|验证|激活|确认)|magic\s+link|verify\s+your|confirm\s+your|activate\s+your|sign\s+in\s+to|log\s+in\s+to|login\s+link|verification\s+link|confirmation\s+link|one[- ]time\s+link|reset\s+your\s+password|complete\s+your\s+(?:registration|sign[- ]?up))",
    re.IGNORECASE,
)


def _url_path_and_query(url_str: str) -> str:
    try:
        parsed = urlsplit(url_str)
        return f"{parsed.path or ''}?{parsed.query}" if parsed.query else (parsed.path or "")
    except Exception:
        return ""


def extract_verification_links(
    subject: str,
    body_text: str,
    body_html: str,
    all_links: Optional[List[str]] = None,
) -> List[str]:
    """Identify credible verification, activation, or magic-login links."""
    links = all_links if all_links is not None else extract_links(body_text, body_html)
    if not links:
        return []
    non_boilerplate = [u for u in links if not _NON_AUTH_LINK_RE.search(u)]
    if not non_boilerplate:
        return []
    high_conf = [u for u in non_boilerplate if _HIGH_CONF_AUTH_URL_RE.search(_url_path_and_query(u))]
    if high_conf:
        return high_conf
    sample = f"{(subject or '')[:2000]}\n{(body_text or '')[:50000]}"
    if _AUTH_INTENT_TEXT_RE.search(sample):
        weak = [u for u in non_boilerplate if _WEAK_AUTH_URL_RE.search(_url_path_and_query(u))]
        return weak or non_boilerplate
    return []


def prioritize_agent_links(
    subject: str,
    body_text: str,
    body_html: str,
    all_links: Optional[List[str]] = None,
) -> List[str]:
    """Place verification/magic links ahead of general links so links[0] is actionable."""
    links = all_links if all_links is not None else extract_links(body_text, body_html)
    if not links:
        return []
    auth_links = extract_verification_links(subject, body_text, body_html, all_links=links)
    if not auth_links:
        return links
    auth_set = set(auth_links)
    return auth_links + [u for u in links if u not in auth_set]


def format_utc_iso(dt: Optional[datetime]) -> str:
    """Return an explicit UTC ISO8601 timestamp string ending with Z."""
    if not dt:
        return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt.isoformat() + "Z"

def normalize_to_utc_naive(dt: Optional[datetime]) -> datetime:
    if not dt:
        return datetime.now(timezone.utc).replace(tzinfo=None)
    if dt.tzinfo is not None:
        return dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


_FUTURE_SKEW_TOLERANCE = timedelta(minutes=5)


def _resolve_mail_timestamps(
    date_str: str,
    server_received_at: Optional[datetime] = None,
    fallback_to_header_for_received: bool = False,
) -> tuple[datetime, datetime]:
    """Resolve (created_at, received_at), preventing future-Date spoofing and preserving backfill dates."""
    now_utc = datetime.now(timezone.utc).replace(tzinfo=None)
    header_utc: Optional[datetime] = None
    if date_str:
        try:
            header_utc = normalize_to_utc_naive(parsedate_to_datetime(date_str))
        except Exception:
            header_utc = None

    if server_received_at is not None:
        received_utc = normalize_to_utc_naive(server_received_at)
    elif fallback_to_header_for_received and header_utc is not None:
        received_utc = min(header_utc, now_utc)
    else:
        received_utc = now_utc

    if received_utc > (now_utc + _FUTURE_SKEW_TOLERANCE):
        received_utc = now_utc

    if header_utc is not None:
        created_utc = received_utc if header_utc > (now_utc + _FUTURE_SKEW_TOLERANCE) else header_utc
    else:
        created_utc = received_utc

    return created_utc, received_utc


def _parse_imap_internaldate(flags_and_headers: str) -> Optional[datetime]:
    """Parse RFC 3501 INTERNALDATE attribute from an IMAP FETCH response header string."""
    if not flags_and_headers:
        return None
    m = re.search(r'INTERNALDATE\s+"([^"]+)"', flags_and_headers, re.IGNORECASE)
    if not m:
        return None
    try:
        return normalize_to_utc_naive(parsedate_to_datetime(m.group(1).strip()))
    except Exception:
        return None

# ----------------- POSTFIX & DOVECOT SYSTEM PROVISIONING -----------------
DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{2,59})$")
MAILBOX_PREFIX_RE = re.compile(r"^[a-z0-9](?:[a-z0-9._+-]{0,62}[a-z0-9])?$")
_provisioning_lock = threading.RLock()


def validate_domain_name(raw: str) -> str:
    name = (raw or "").strip().lower()
    if not name or not DOMAIN_RE.match(name):
        raise HTTPException(status_code=400, detail="请输入有效的域名")
    return name


def validate_mailbox_prefix(raw: str) -> str:
    pfx = (raw or "").strip().lower()
    if not pfx or ".." in pfx or not MAILBOX_PREFIX_RE.match(pfx):
        raise HTTPException(status_code=400, detail="邮箱前缀格式无效，仅允许字母、数字及 . _ + -")
    return pfx


def _safe_vmail_path(*parts: str) -> str:
    vmail_root = os.path.realpath(VMAIL_DIR)
    norm_root = os.path.normcase(vmail_root)
    target = os.path.realpath(os.path.join(vmail_root, *parts))
    norm_target = os.path.normcase(target)
    if norm_target == norm_root or os.path.commonpath([norm_root, norm_target]) != norm_root:
        raise ValueError(f"Path escapes VMAIL_DIR: {target}")
    return target


def _atomic_write_text(path: str, content: str, mode: int = 0o644) -> None:
    abs_path = os.path.abspath(path)
    parent = os.path.dirname(abs_path)
    os.makedirs(parent, exist_ok=True)
    prev_stat = None
    try:
        if os.path.exists(abs_path):
            prev_stat = os.stat(abs_path)
    except Exception:
        prev_stat = None
    fd, tmp_path = tempfile.mkstemp(dir=parent, prefix=".tmp_prism_")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
        if prev_stat is not None and hasattr(os, "chown"):
            try:
                os.chown(tmp_path, prev_stat.st_uid, prev_stat.st_gid)
            except Exception:
                pass
        try:
            os.chmod(tmp_path, mode if prev_stat is None else (prev_stat.st_mode & 0o777) or mode)
        except Exception:
            pass
        os.replace(tmp_path, abs_path)
    except Exception:
        try:
            os.remove(tmp_path)
        except Exception:
            pass
        raise


def _write_private_bytes(path: str, data: bytes) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    try:
        os.chmod(path, 0o600)
    except Exception:
        pass


def _safe_chown_vmail(path: str) -> None:
    if os.name != "nt" and shutil.which("chown"):
        subprocess.run(["chown", "-R", "vmail:vmail", path], check=False)


def _upgrade_legacy_dovecot_passwords() -> None:
    if not os.path.isfile(DOVECOT_USERS):
        return
    try:
        with _provisioning_lock:
            with open(DOVECOT_USERS, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
            if ":{PLAIN}PrismMail2026:" in content:
                updated = content.replace(":{PLAIN}PrismMail2026:", ":!:")
                _atomic_write_text(DOVECOT_USERS, updated, mode=0o640)
    except Exception as e:
        print(f"upgrade_legacy_dovecot_passwords notice: {e}")


class SystemProvisioningError(RuntimeError):
    """Raised when Maildir / Postfix / Dovecot provisioning or archival fails."""


def _sync_postfix_virtual_file(new_content: str) -> bool:
    _atomic_write_text(POSTFIX_VIRTUAL, new_content, mode=0o644)
    if shutil.which("postmap"):
        subprocess.run(["postmap", POSTFIX_VIRTUAL], check=True)
    if shutil.which("postconf"):
        cur_maps = subprocess.check_output(["postconf", "-h", "virtual_alias_maps"], text=True).strip()
        if not cur_maps:
            subprocess.run(["postconf", "-e", f"virtual_alias_maps = hash:{POSTFIX_VIRTUAL}"], check=True)
    return True


def _ensure_domain_standard_aliases_locked(domain_name: str) -> bool:
    """Ensure postmaster@, abuse@, and root@ forward to admin@<domain> unless already defined."""
    virtual_parent = os.path.dirname(POSTFIX_VIRTUAL) or "."
    if not (os.path.exists(POSTFIX_VIRTUAL) or (shutil.which("postconf") and os.path.isdir(virtual_parent))):
        return False

    virt_content = ""
    if os.path.exists(POSTFIX_VIRTUAL):
        with open(POSTFIX_VIRTUAL, "r", encoding="utf-8", errors="ignore") as f:
            virt_content = f.read()

    vmb_content = ""
    if os.path.exists(POSTFIX_VMAILBOX):
        with open(POSTFIX_VMAILBOX, "r", encoding="utf-8", errors="ignore") as f:
            vmb_content = f.read()

    admin_target = f"admin@{domain_name}"
    added_lines: List[str] = []
    for alias_pfx in STANDARD_DOMAIN_ALIASES:
        alias_addr = f"{alias_pfx}@{domain_name}"
        if re.search(rf"(?m)^{re.escape(alias_addr)}\s+", virt_content):
            continue
        if re.search(rf"(?m)^{re.escape(alias_addr)}\s+", vmb_content):
            continue
        added_lines.append(f"{alias_addr} {admin_target}\n")

    if not added_lines:
        return False

    sep = "\n" if (virt_content and not virt_content.endswith("\n")) else ""
    new_content = f"{virt_content}{sep}{''.join(added_lines)}"
    return _sync_postfix_virtual_file(new_content)


def ensure_system_domain(domain_name: str, strict: bool = False):
    """Ensure domain directory exists in /var/vmail, registered in Postfix virtual_mailbox_domains, with RFC standard aliases."""
    domain_name = (domain_name or "").strip().lower()
    if not domain_name or not DOMAIN_RE.match(domain_name):
        if strict:
            raise SystemProvisioningError(f"无效的系统域名: {domain_name!r}")
        return
    if not os.path.isdir(VMAIL_DIR):
        if strict and os.environ.get("PRISM_DEV_ALLOW_NO_VMAIL", "").strip() != "1":
            raise SystemProvisioningError(f"邮件存储根目录不可用: {VMAIL_DIR}")
        return
    try:
        with _provisioning_lock:
            domain_dir = _safe_vmail_path(domain_name)
            os.makedirs(domain_dir, exist_ok=True)
            _safe_chown_vmail(domain_dir)

            need_reload = False
            if shutil.which("postconf"):
                out = subprocess.check_output(["postconf", "-h", "virtual_mailbox_domains"], text=True).strip()
                domains = [d.strip() for d in re.split(r"[\s,]+", out) if d.strip()]
                if domain_name not in domains:
                    domains.append(domain_name)
                    new_val = ", ".join(domains)
                    subprocess.run(["postconf", "-e", f"virtual_mailbox_domains = {new_val}"], check=True)
                    need_reload = True

            if _ensure_domain_standard_aliases_locked(domain_name):
                need_reload = True

            if need_reload and shutil.which("postfix"):
                subprocess.run(["postfix", "reload"], check=True)
    except Exception as e:
        if strict:
            raise SystemProvisioningError(f"系统域名配置失败 ({domain_name}): {e}") from e
        print(f"ensure_system_domain notice ({domain_name}): {e}")


def provision_system_mailbox(domain_name: str, prefix: str, strict: bool = False):
    """Ensure Maildir, /etc/postfix/vmailbox, and /etc/dovecot/users have this mailbox configured."""
    domain_name = (domain_name or "").strip().lower()
    prefix = (prefix or "").strip().lower()
    if (
        not DOMAIN_RE.match(domain_name)
        or ".." in prefix
        or not MAILBOX_PREFIX_RE.match(prefix)
    ):
        if strict:
            raise SystemProvisioningError(f"无效的系统邮箱参数: {prefix}@{domain_name}")
        return
    full_address = f"{prefix}@{domain_name}"
    if not os.path.isdir(VMAIL_DIR):
        if strict and os.environ.get("PRISM_DEV_ALLOW_NO_VMAIL", "").strip() != "1":
            raise SystemProvisioningError(f"邮件存储根目录不可用: {VMAIL_DIR}")
        return

    try:
        with _provisioning_lock:
            ensure_system_domain(domain_name, strict=strict)
            mb_root = _safe_vmail_path(domain_name, prefix)
            target_maildir = _safe_vmail_path(domain_name, prefix, "Maildir")
            for sub in ("cur", "new", "tmp"):
                os.makedirs(os.path.join(target_maildir, sub), exist_ok=True)
            if not all(os.path.isdir(os.path.join(target_maildir, sub)) for sub in ("cur", "new", "tmp")):
                raise SystemProvisioningError(f"Maildir 目录初始化校验失败: {target_maildir}")
            _safe_chown_vmail(mb_root)

            # 1. Ensure /etc/postfix/vmailbox entry (and remove shadowing standard alias if creating dedicated postmaster/abuse/root inbox)
            need_reload = False
            if prefix in STANDARD_DOMAIN_ALIASES and os.path.exists(POSTFIX_VIRTUAL):
                with open(POSTFIX_VIRTUAL, "r", encoding="utf-8", errors="ignore") as vf:
                    v_lines = vf.readlines()
                kept_v_lines = [ln for ln in v_lines if not re.match(rf"^{re.escape(full_address)}\s+", ln.strip())]
                if len(kept_v_lines) != len(v_lines):
                    _sync_postfix_virtual_file("".join(kept_v_lines))
                    need_reload = True

            if os.path.exists(POSTFIX_VMAILBOX):
                with open(POSTFIX_VMAILBOX, "r", encoding="utf-8", errors="ignore") as f:
                    vmb_content = f.read()
                pattern = rf"(?m)^{re.escape(full_address)}\s+"
                if not re.search(pattern, vmb_content):
                    sep = "\n" if (vmb_content and not vmb_content.endswith("\n")) else ""
                    new_content = f"{vmb_content}{sep}{full_address} {domain_name}/{prefix}/Maildir/\n"
                    _atomic_write_text(POSTFIX_VMAILBOX, new_content, mode=0o644)
                    if shutil.which("postmap"):
                        subprocess.run(["postmap", POSTFIX_VMAILBOX], check=True)
                    need_reload = True

            if need_reload and shutil.which("postfix"):
                subprocess.run(["postfix", "reload"], check=True)

            # 2. Ensure /etc/dovecot/users entry (Critical for Dovecot LMTP delivery, password login locked)
            if os.path.exists(DOVECOT_USERS):
                with open(DOVECOT_USERS, "r", encoding="utf-8", errors="ignore") as f:
                    dovecot_content = f.read()
                pattern = rf"(?m)^{re.escape(full_address)}:"
                if not re.search(pattern, dovecot_content):
                    sep = "\n" if (dovecot_content and not dovecot_content.endswith("\n")) else ""
                    vmail_base = VMAIL_DIR.rstrip("/\\")
                    user_line = f"{full_address}:!:5000:5000::{vmail_base}/{domain_name}/{prefix}::\n"
                    _atomic_write_text(DOVECOT_USERS, f"{dovecot_content}{sep}{user_line}", mode=0o640)
    except SystemProvisioningError:
        if strict:
            raise
    except Exception as e:
        if strict:
            raise SystemProvisioningError(f"系统邮箱开通失败 ({full_address}): {e}") from e
        print(f"provision_system_mailbox notice ({full_address}): {e}")


def deprovision_system_mailbox(domain_name: str, prefix: str, strict: bool = False):
    """Remove mailbox from Postfix, Dovecot, and archive its Maildir so sync does not resurrect it."""
    domain_name = (domain_name or "").strip().lower()
    prefix = (prefix or "").strip().lower()
    if (
        not DOMAIN_RE.match(domain_name)
        or ".." in prefix
        or not MAILBOX_PREFIX_RE.match(prefix)
    ):
        if strict:
            raise SystemProvisioningError(f"无效的系统邮箱参数: {prefix}@{domain_name}")
        return
    full_address = f"{prefix}@{domain_name}"
    if not os.path.isdir(VMAIL_DIR):
        if strict and os.environ.get("PRISM_DEV_ALLOW_NO_VMAIL", "").strip() != "1":
            raise SystemProvisioningError(f"邮件存储根目录不可用: {VMAIL_DIR}")
        return

    try:
        with _provisioning_lock:
            # 1. Remove from /etc/postfix/vmailbox (and restore standard alias -> admin@ if domain still active)
            need_reload = False
            vmb_after = ""
            if os.path.exists(POSTFIX_VMAILBOX):
                with open(POSTFIX_VMAILBOX, "r", encoding="utf-8", errors="ignore") as f:
                    lines = f.readlines()
                new_lines = [ln for ln in lines if not re.match(rf"^{re.escape(full_address)}\s+", ln.strip())]
                vmb_after = "".join(new_lines)
                if len(new_lines) != len(lines):
                    _atomic_write_text(POSTFIX_VMAILBOX, vmb_after, mode=0o644)
                    if shutil.which("postmap"):
                        subprocess.run(["postmap", POSTFIX_VMAILBOX], check=True)
                    need_reload = True

            if (
                prefix in STANDARD_DOMAIN_ALIASES
                and os.path.exists(POSTFIX_VIRTUAL)
                and re.search(rf"(?m)^admin@{re.escape(domain_name)}\s+", vmb_after)
            ):
                if _ensure_domain_standard_aliases_locked(domain_name):
                    need_reload = True

            if need_reload and shutil.which("postfix"):
                subprocess.run(["postfix", "reload"], check=True)

            # 2. Remove from /etc/dovecot/users
            if os.path.exists(DOVECOT_USERS):
                with open(DOVECOT_USERS, "r", encoding="utf-8", errors="ignore") as f:
                    lines = f.readlines()
                new_lines = [ln for ln in lines if not ln.strip().startswith(f"{full_address}:")]
                if len(new_lines) != len(lines):
                    _atomic_write_text(DOVECOT_USERS, "".join(new_lines), mode=0o640)

            # 3. Move Maildir into /var/vmail/.trash so sync_maildir_to_db won't recreate it
            mb_dir = _safe_vmail_path(domain_name, prefix)
            if os.path.exists(mb_dir):
                trash_root = _safe_vmail_path(".trash")
                os.makedirs(trash_root, exist_ok=True)
                dest = _safe_vmail_path(".trash", f"{domain_name}_{prefix}_{int(time.time())}_{secrets.token_hex(3)}")
                shutil.move(mb_dir, dest)
                if os.path.exists(mb_dir):
                    raise SystemProvisioningError(f"残留邮箱目录未被移出: {mb_dir}")
    except SystemProvisioningError:
        if strict:
            raise
    except Exception as e:
        if strict:
            raise SystemProvisioningError(f"系统邮箱停用失败 ({full_address}): {e}") from e
        print(f"deprovision_system_mailbox notice ({full_address}): {e}")


def deprovision_system_domain(domain_name: str, strict: bool = False):
    """Archive empty domain dir in VMAIL_DIR and unregister it from Postfix virtual_mailbox_domains."""
    domain_name = (domain_name or "").strip().lower()
    if not domain_name or not DOMAIN_RE.match(domain_name):
        if strict:
            raise SystemProvisioningError(f"无效的系统域名: {domain_name!r}")
        return
    if not os.path.isdir(VMAIL_DIR):
        return
    try:
        with _provisioning_lock:
            need_reload = False
            if os.path.exists(POSTFIX_VIRTUAL):
                with open(POSTFIX_VIRTUAL, "r", encoding="utf-8", errors="ignore") as vf:
                    v_lines = vf.readlines()
                dom_suffix_re = re.compile(rf"^[^\s#]+@{re.escape(domain_name)}(?:\s|$)", re.IGNORECASE)
                kept_v_lines = [ln for ln in v_lines if not dom_suffix_re.match(ln.strip())]
                if len(kept_v_lines) != len(v_lines):
                    _sync_postfix_virtual_file("".join(kept_v_lines))
                    need_reload = True

            if shutil.which("postconf"):
                out = subprocess.check_output(["postconf", "-h", "virtual_mailbox_domains"], text=True).strip()
                domains = [d.strip() for d in re.split(r"[\s,]+", out) if d.strip()]
                if domain_name in domains:
                    remaining = [d for d in domains if d != domain_name]
                    subprocess.run(["postconf", "-e", f"virtual_mailbox_domains = {', '.join(remaining)}"], check=True)
                    need_reload = True

            if need_reload and shutil.which("postfix"):
                subprocess.run(["postfix", "reload"], check=True)
            domain_dir = _safe_vmail_path(domain_name)
            if os.path.exists(domain_dir):
                trash_root = _safe_vmail_path(".trash")
                os.makedirs(trash_root, exist_ok=True)
                dest = _safe_vmail_path(".trash", f"{domain_name}_domain_{int(time.time())}_{secrets.token_hex(3)}")
                shutil.move(domain_dir, dest)
                if os.path.exists(domain_dir):
                    raise SystemProvisioningError(f"残留域名目录未被移出: {domain_dir}")
    except SystemProvisioningError:
        if strict:
            raise
    except Exception as e:
        if strict:
            raise SystemProvisioningError(f"系统域名停用失败 ({domain_name}): {e}") from e
        print(f"deprovision_system_domain notice ({domain_name}): {e}")

# ----------------- REAL MAILDIR SYNCHRONIZER -----------------
_sync_lock = threading.Lock()
_last_sync_ts: float = 0.0
DOVECOT_META_FILES = {"maildirfolder", "subscriptions"}

def is_maildir_message_file(filename: str) -> bool:
    if not filename or filename.startswith("."):
        return False
    if filename in DOVECOT_META_FILES or filename.startswith("dovecot"):
        return False
    return True

def sync_maildir_to_db(
    db: Session,
    force: bool = False,
    sync_external: Optional[bool] = None,
    target_mailbox_id: Optional[int] = None,
    target_address: Optional[str] = None,
    target_domain: Optional[str] = None,
    allowed_addresses: Optional[List[str]] = None,
):
    """Scan /var/vmail (full or targeted) and sync real mailboxes and messages idempotently."""
    global _last_sync_ts
    do_sync_external = force if sync_external is None else bool(sync_external)
    is_targeted = bool(
        target_mailbox_id
        or target_address
        or target_domain
        or (allowed_addresses and len(allowed_addresses) <= 10)
    )
    now_ts = time.time()
    if not is_targeted and not force and (now_ts - _last_sync_ts) < 2.0:
        return

    with _sync_lock:
        now_ts = time.time()
        if not is_targeted and not force and (now_ts - _last_sync_ts) < 2.0:
            return
        if not is_targeted:
            _last_sync_ts = now_ts

        allowed_domains: Optional[set[str]] = None
        allowed_pairs: Optional[set[tuple[str, str]]] = None
        allowed_prefixes: Optional[set[str]] = None

        if target_mailbox_id:
            mb_t = db.get(Mailbox, target_mailbox_id)
            if (
                not mb_t
                or mb_t.is_external
                or not mb_t.domain
                or getattr(mb_t.domain, "is_external", False)
            ):
                return
            t_dom = mb_t.domain.name.strip().lower()
            t_pfx = mb_t.prefix.strip().lower()
            allowed_domains = {t_dom}
            allowed_pairs = {(t_dom, t_pfx)}
        elif target_address:
            addr = target_address.strip().lower()
            if "@" in addr:
                t_pfx, t_dom = addr.split("@", 1)
                if db.query(Domain.id).filter(Domain.name == t_dom, Domain.is_external == True).first():
                    return
                if db.query(Mailbox.id).filter(Mailbox.address == addr, Mailbox.is_external == True).first():
                    return
                allowed_domains = {t_dom}
                allowed_pairs = {(t_dom, t_pfx)}
            elif addr:
                allowed_prefixes = {addr}
        elif target_domain:
            t_dom = target_domain.strip().lower()
            if db.query(Domain.id).filter(Domain.name == t_dom, Domain.is_external == True).first():
                return
            if t_dom:
                allowed_domains = {t_dom}

        if allowed_addresses:
            policy_pairs = {
                (a.split("@", 1)[1].strip().lower(), a.split("@", 1)[0].strip().lower())
                for a in allowed_addresses
                if "@" in a
            }
            if not policy_pairs:
                return
            if allowed_pairs is not None:
                allowed_pairs &= policy_pairs
            elif allowed_prefixes is not None:
                allowed_pairs = {(d, p) for d, p in policy_pairs if p in allowed_prefixes}
            elif allowed_domains is not None:
                allowed_pairs = {(d, p) for d, p in policy_pairs if d in allowed_domains}
            elif len(allowed_addresses) <= 10:
                allowed_pairs = policy_pairs
            if allowed_pairs is not None:
                if not allowed_pairs:
                    return
                allowed_domains = {d for d, _ in allowed_pairs}

        # 1. Ensure master admin user exists
        user = get_primary_admin(db)
        if not user:
            user = User(
                username="admin",
                display_name="个人专属工作台",
                email=os.environ.get("PRISM_ADMIN_EMAIL", "admin@example.com"),
                role="admin",
                theme_mode="dark"
            )
            db.add(user)
            db.commit()

        # Seed default business groups and labels ONLY ONCE on initial bootstrap,
        # so user-deleted default groups never silently resurrect on subsequent syncs.
        default_groups = [
            {"name": "常用邮箱", "icon": "Inbox", "color": "#6366f1", "sort_order": 1},
            {"name": "自动化", "icon": "Bot", "color": "#a855f7", "sort_order": 2},
            {"name": "服务通知", "icon": "Bell", "color": "#f59e0b", "sort_order": 3},
            {"name": "账单订阅", "icon": "CreditCard", "color": "#10b981", "sort_order": 4},
        ]
        u_settings = dict(user.settings or {})
        if not u_settings.get("default_labels_initialized"):
            has_existing = (
                db.query(MailboxLabel.id).first() is not None
                or db.query(MailboxGroup.id).first() is not None
            )
            if not has_existing:
                for dg in default_groups:
                    db.add(MailboxGroup(user_id=user.id, **dg))
                    db.add(MailboxLabel(user_id=user.id, **dg))
            u_settings["default_labels_initialized"] = True
            user.settings = u_settings
            db.commit()

        grp_by_name = {g.name: g for g in db.query(MailboxGroup).filter(owned_user_id_filter(MailboxGroup.user_id, user)).all()}
        lbl_by_name = {l.name: l for l in db.query(MailboxLabel).filter(owned_user_id_filter(MailboxLabel.user_id, user)).all()}

        grp_core = grp_by_name.get("常用邮箱") or grp_by_name.get("核心日常与管理")
        grp_alert = grp_by_name.get("服务通知") or grp_by_name.get("监控与运维告警")
        grp_ai = grp_by_name.get("自动化") or grp_by_name.get("AI Agent 自动化")
        grp_finance = grp_by_name.get("账单订阅") or grp_by_name.get("账单与财务结算")

        lbl_core = lbl_by_name.get("常用邮箱") or lbl_by_name.get("核心日常与管理")
        lbl_alert = lbl_by_name.get("服务通知") or lbl_by_name.get("监控与运维告警")
        lbl_ai = lbl_by_name.get("自动化") or lbl_by_name.get("AI Agent 自动化")
        lbl_finance = lbl_by_name.get("账单订阅") or lbl_by_name.get("账单与财务结算")

        if not os.path.exists(VMAIL_DIR):
            return

        # 2. Discover domains in /var/vmail (direct lookup when targeted)
        IGNORE_DIRS = {"sieve", "lost+found", ".trash"}
        if allowed_domains is not None:
            raw_domain_names = [
                d for d in sorted(allowed_domains)
                if os.path.isdir(os.path.join(VMAIL_DIR, d))
            ]
        else:
            raw_domain_names = os.listdir(VMAIL_DIR)

        for raw_domain_name in raw_domain_names:
            domain_name = raw_domain_name.strip().lower()
            if (
                raw_domain_name.startswith(".")
                or domain_name in IGNORE_DIRS
                or not DOMAIN_RE.match(domain_name)
            ):
                continue
            domain_path = os.path.join(VMAIL_DIR, raw_domain_name)
            if not os.path.isdir(domain_path):
                continue

            domain = db.query(Domain).filter(Domain.name == domain_name).first()
            if domain and getattr(domain, "is_external", False):
                continue
            if not domain:
                domain = Domain(
                    user_id=user.id,
                    name=domain_name,
                    description=f"主站域名 @{domain_name}",
                    is_verified=True,
                    mx_record=f"mail.{domain_name}",
                    spf_record="v=spf1 mx ~all"
                )
                db.add(domain)
                db.commit()
                db.refresh(domain)

            # 3. Discover mailboxes under this domain (direct lookup when targeted)
            if allowed_pairs is not None:
                raw_prefixes = [
                    p for d, p in sorted(allowed_pairs)
                    if d == domain_name and os.path.isdir(os.path.join(domain_path, p))
                ]
            elif allowed_prefixes is not None:
                raw_prefixes = [
                    p for p in sorted(allowed_prefixes)
                    if os.path.isdir(os.path.join(domain_path, p))
                ]
            else:
                raw_prefixes = os.listdir(domain_path)

            for raw_prefix in raw_prefixes:
                prefix = raw_prefix.strip().lower()
                if raw_prefix.startswith(".") or ".." in prefix or not MAILBOX_PREFIX_RE.match(prefix):
                    continue
                mb_path = os.path.join(domain_path, raw_prefix)
                if not os.path.isdir(mb_path):
                    continue

                full_address = f"{prefix}@{domain_name}"
                target_group = None
                role = "personal"
                if prefix in ["admin", "root", "master"]:
                    role = "admin"
                    target_group = grp_core
                elif any(k in prefix for k in ["billing", "invoice", "finance", "pay"]):
                    role = "billing"
                    target_group = grp_finance
                elif any(k in prefix for k in ["alert", "monitor", "ops", "log", "status", "notice"]):
                    role = "alert"
                    target_group = grp_alert
                elif any(k in prefix for k in ["bot", "agent", "ai", "webhook", "hermes"]) or prefix.isdigit():
                    role = "bot"
                    target_group = grp_ai
                else:
                    target_group = grp_core

                mb = db.query(Mailbox).filter(Mailbox.address == full_address).first()
                if not mb:
                    mb = Mailbox(
                        domain_id=domain.id,
                        owner_id=user.id,
                        group_id=target_group.id if target_group else None,
                        role=role,
                        prefix=prefix,
                        address=full_address,
                        name="主邮箱" if prefix == "admin" else prefix,
                        is_default=(prefix == "admin"),
                        is_vip=False
                    )
                    db.add(mb)
                    db.commit()
                    db.refresh(mb)

                    # Assign initial label mapping only when discovering a brand-new mailbox,
                    # so deleting a group or unassigning all groups from an existing mailbox sticks.
                    t_lbl = lbl_core
                    if role == "billing":
                        t_lbl = lbl_finance
                    elif role == "alert":
                        t_lbl = lbl_alert
                    elif role == "bot":
                        t_lbl = lbl_ai
                    if t_lbl:
                        db.add(MailboxLabelMapping(mailbox_id=mb.id, label_id=t_lbl.id))
                        db.commit()

                # 4. Import messages from Maildir (cur, new, .Sent, .Drafts, .Trash, .Junk)
                maildir_path = os.path.join(mb_path, "Maildir")
                if not os.path.exists(maildir_path):
                    maildir_path = mb_path

                folder_scan_map = [
                    ("inbox", "cur", False),
                    ("inbox", "new", False),
                    ("inbox", os.path.join(".Junk", "cur"), True),
                    ("inbox", os.path.join(".Junk", "new"), True),
                    ("sent", os.path.join(".Sent", "cur"), False),
                    ("sent", os.path.join(".Sent", "new"), False),
                    ("drafts", os.path.join(".Drafts", "cur"), False),
                    ("drafts", os.path.join(".Drafts", "new"), False),
                    ("trash", os.path.join(".Trash", "cur"), False),
                    ("trash", os.path.join(".Trash", "new"), False),
                ]

                # Load lightweight column tuples instead of hydrating body blobs for every existing message.
                existing_mail_map = {
                    row.maildir_key: (row.id, row.maildir_path, row.is_deleted, row.preview)
                    for row in db.query(
                        Mail.id,
                        Mail.maildir_key,
                        Mail.maildir_path,
                        Mail.is_deleted,
                        Mail.preview,
                    ).filter(
                        Mail.mailbox_id == mb.id,
                        Mail.maildir_key.isnot(None),
                    ).all()
                    if row.maildir_key
                }
                mailbox_dirty = False

                for folder_type, rel_sub, is_junk in folder_scan_map:
                    sub_dir = os.path.join(maildir_path, rel_sub)
                    if not os.path.exists(sub_dir):
                        continue

                    for filename in os.listdir(sub_dir):
                        if not is_maildir_message_file(filename):
                            continue
                        file_full = os.path.join(sub_dir, filename)
                        if os.path.islink(file_full) or not os.path.isfile(file_full):
                            continue

                        base_key = filename.split(":2,")[0]
                        maildir_key = f"{mb.id}:{base_key}"

                        # 1) Fast check by maildir_key
                        existing_info = existing_mail_map.get(maildir_key)
                        if existing_info is not None:
                            e_id, e_path, e_deleted, e_prev = existing_info
                            if e_deleted:
                                continue
                            needs_path = e_path != file_full
                            needs_preview = bool((e_prev or "").lstrip().startswith("<"))
                            if needs_path or needs_preview:
                                existing_by_key = db.get(Mail, e_id)
                                if existing_by_key and not existing_by_key.is_deleted:
                                    dirty = False
                                    if existing_by_key.maildir_path != file_full:
                                        existing_by_key.maildir_path = file_full
                                        dirty = True
                                    if existing_by_key.body_html and (not existing_by_key.body_text or (existing_by_key.preview or "").lstrip().startswith("<")):
                                        existing_by_key.body_text = html_to_plain_text(existing_by_key.body_html)
                                        existing_by_key.preview = build_clean_preview(existing_by_key.body_text, existing_by_key.body_html)
                                        dirty = True
                                    if dirty:
                                        existing_mail_map[maildir_key] = (
                                            existing_by_key.id,
                                            existing_by_key.maildir_path,
                                            existing_by_key.is_deleted,
                                            existing_by_key.preview,
                                        )
                                        mailbox_dirty = True
                            continue

                        # Parse message file
                        try:
                            with open(file_full, "rb") as f:
                                msg = email.message_from_binary_file(f, policy=policy.default)
                        except Exception:
                            continue

                        subject = str(msg.get("Subject", "(无主题)") or "(无主题)").strip()
                        sender = str(msg.get("From", "Unknown") or "Unknown").strip()
                        recipient = str(msg.get("To", full_address) or full_address).strip()
                        # 原始收件人分类仅针对收到的邮件；sent/drafts 的收件人是对方，不打标。
                        if folder_type == "inbox":
                            recipient_address, recipient_domain = extract_original_recipient(
                                msg, full_address
                            )
                        else:
                            recipient_address, recipient_domain = "", ""
                        msg_id = str(msg.get("Message-ID", "") or "").strip()
                        date_str = str(msg.get("Date", "") or "").strip()

                        try:
                            file_mtime = datetime.fromtimestamp(os.path.getmtime(file_full), tz=timezone.utc).replace(tzinfo=None)
                        except Exception:
                            file_mtime = None
                        mail_date, received_date = _resolve_mail_timestamps(date_str, server_received_at=file_mtime)

                        body_text, body_html, attachments = extract_mime_bodies_and_attachments(msg)
                        preview = build_clean_preview(body_text, body_html)

                        # 2) Check if this matches a legacy DB row that didn't have maildir_key yet
                        # Sender and subject alone cannot identify an email:
                        # two distinct messages may share both values.
                        legacy_candidates = db.query(Mail).filter(
                            Mail.mailbox_id == mb.id,
                            Mail.maildir_key.is_(None),
                            Mail.folder == folder_type,
                            Mail.message_id == msg_id,
                        ).all() if msg_id else []
                        legacy_row = next(
                            (
                                r for r in legacy_candidates
                                if (r.subject or "").strip() == subject
                                and (r.sender or "").strip() == sender
                                and (r.recipient or "").strip() == recipient
                                and (r.body_text or "") == body_text
                            ),
                            None
                        )

                        if legacy_row:
                            try:
                                with db.begin_nested():
                                    legacy_row.maildir_key = maildir_key
                                    legacy_row.maildir_path = file_full
                                    legacy_row.message_id = msg_id
                                    legacy_row.subject = subject
                                    legacy_row.sender = sender
                                    legacy_row.created_at = mail_date
                                    legacy_row.received_at = received_date
                                    if body_text:
                                        legacy_row.body_text = body_text
                                    if body_html:
                                        legacy_row.body_html = body_html
                                    legacy_row.preview = preview
                                    if recipient_address and not (legacy_row.recipient_address or ""):
                                        legacy_row.recipient_address = recipient_address
                                        legacy_row.recipient_domain = recipient_domain
                                    if recipient_address:
                                        legacy_row.tags = _merge_tags(
                                            _safe_mail_tags(legacy_row),
                                            recipient_classification_tags(
                                                legacy_row.recipient_address or recipient_address,
                                                legacy_row.recipient_domain or recipient_domain,
                                            ),
                                        )
                                    if attachments:
                                        legacy_row.has_attachments = True
                                        legacy_row.attachments_json = json.dumps(attachments, ensure_ascii=False)
                                    db.add(legacy_row)
                                    db.flush()
                                existing_mail_map[maildir_key] = (
                                    legacy_row.id,
                                    file_full,
                                    False,
                                    preview,
                                )
                                mailbox_dirty = True
                            except IntegrityError:
                                existing_mail_map[maildir_key] = (0, file_full, False, preview)
                            continue

                        # 3) Otherwise insert new Mail record
                        tags = []
                        codes = extract_verification_codes(subject, body_text)
                        if codes:
                            tags.append("验证码")
                        if "invoice" in subject.lower() or "账单" in subject or "receipt" in subject.lower():
                            tags.append("账单")
                        if "dmarc" in subject.lower():
                            tags.append("DMARC")
                        if "test" in subject.lower():
                            tags.append("测试")
                        if is_junk:
                            tags.append("垃圾箱")
                        tags = _merge_tags(
                            tags,
                            recipient_classification_tags(recipient_address, recipient_domain),
                        )

                        # Determine read status from Maildir flags (:2,S means Seen)
                        is_seen = ":2," in filename and "S" in filename.split(":2,")[-1]

                        mail_entry = Mail(
                            mailbox_id=mb.id,
                            folder=folder_type,
                            sender=sender,
                            recipient=recipient,
                            recipient_address=recipient_address,
                            recipient_domain=recipient_domain,
                            subject=subject,
                            preview=preview,
                            body_html=body_html,
                            body_text=body_text,
                            has_attachments=bool(attachments),
                            attachments_json=json.dumps(attachments, ensure_ascii=False),
                            is_read=is_seen,
                            is_deleted=False,
                            tags_json=json.dumps(tags, ensure_ascii=False),
                            maildir_key=maildir_key,
                            maildir_path=file_full,
                            message_id=msg_id,
                            created_at=mail_date,
                            received_at=received_date,
                        )
                        try:
                            with db.begin_nested():
                                db.add(mail_entry)
                                db.flush()
                                # 推送 outbox 与入库同事务（inbox 才推、历史信被
                                # 新鲜度窗口挡住；失败只降级不推，不影响入库）。
                                enqueue_push_for_mail(db, mail_entry)
                            existing_mail_map[maildir_key] = (
                                mail_entry.id,
                                file_full,
                                False,
                                preview,
                            )
                            mailbox_dirty = True
                        except IntegrityError:
                            existing_mail_map[maildir_key] = (0, file_full, False, preview)

                if mailbox_dirty:
                    db.commit()

    # Trigger full external IMAP sync only when requested (e.g. explicit manual UI refresh)
    if do_sync_external:
        try:
            sync_all_external_mailboxes(force=True)
        except Exception as e:
            print("External IMAP sync notice:", e)

# ----------------- EXTERNAL THIRD-PARTY IMAP/SMTP ENGINE (GMAIL / QQ / 163 / OUTLOOK) -----------------
EXTERNAL_PROVIDERS: Dict[str, Dict[str, Any]] = {
    "gmail": {
        "id": "gmail",
        "name": "Gmail 谷歌邮箱",
        "domains": ["gmail.com", "googlemail.com"],
        "imap_host": "imap.gmail.com",
        "imap_port": 993,
        "smtp_host": "smtp.gmail.com",
        "smtp_port": 465,
        "guide_url": "https://myaccount.google.com/apppasswords",
        "guide": "请先开启 Google 两步验证，再前往 myaccount.google.com/apppasswords 生成 16 位应用专用密码填入（Gmail 个人版已默认开启 IMAP，勿填账号密码）。"
    },
    "qq": {
        "id": "qq",
        "name": "QQ 邮箱 / Foxmail",
        "domains": ["qq.com", "foxmail.com", "vip.qq.com"],
        "imap_host": "imap.qq.com",
        "imap_port": 993,
        "smtp_host": "smtp.qq.com",
        "smtp_port": 465,
        "guide_url": "https://mail.qq.com",
        "guide": "请用电脑浏览器登录 mail.qq.com，进入「设置 -> 账号与安全（旧版为账户）-> POP3/IMAP/SMTP 服务」开启 IMAP/SMTP 并生成 16 位授权码（手机 App 无此入口，勿填 QQ 密码）。"
    },
    "163": {
        "id": "163",
        "name": "网易 163 / 126 邮箱",
        "domains": ["163.com", "126.com", "yeah.net"],
        "imap_host": "imap.163.com",
        "imap_port": 993,
        "smtp_host": "smtp.163.com",
        "smtp_port": 465,
        "guide_url": "https://mail.163.com",
        "guide": "请用电脑浏览器登录网易邮箱网页版，进入「设置 -> POP3/SMTP/IMAP」开启 IMAP/SMTP 服务，短信验证后复制 16 位客户端授权密码（仅显示一次）。"
    },
    "outlook": {
        "id": "outlook",
        "name": "Outlook / Hotmail",
        "domains": ["outlook.com", "hotmail.com", "live.com", "msn.com"],
        "imap_host": "outlook.office365.com",
        "imap_port": 993,
        "smtp_host": "smtp.office365.com",
        "smtp_port": 587,
        "guide_url": "https://outlook.live.com/mail/0/options/mail/forwarding",
        "guide": "微软已自 2024 年 9 月起对个人版 Outlook / Hotmail 停用密码与应用密码直连 IMAP（强制 OAuth2），建议在 Outlook 网页版设置自动转发；此入口仅适用于仍支持传统 IMAP 的企业 / 自托管 Exchange。"
    },
    "icloud": {
        "id": "icloud",
        "name": "Apple iCloud 邮箱",
        "domains": ["icloud.com", "me.com", "mac.com"],
        "imap_host": "imap.mail.me.com",
        "imap_port": 993,
        "smtp_host": "smtp.mail.me.com",
        "smtp_port": 587,
        "guide_url": "https://account.apple.com",
        "guide": "请开启双重认证后登录 account.apple.com，进入「登录与安全 -> App 专用密码」生成 16 位密码（保留短横线完整粘贴，勿填 Apple 账户主密码）。"
    },
    "custom": {
        "id": "custom",
        "name": "自定义 IMAP/SMTP 邮箱",
        "domains": [],
        "imap_host": "",
        "imap_port": 993,
        "smtp_host": "",
        "smtp_port": 465,
        "guide_url": "",
        "guide": "支持接入任意企业邮箱（腾讯企邮、阿里企邮、飞书邮箱）或外部自建邮局，请填写对应的 IMAP 与 SMTP 服务器地址及客户端授权密码。"
    }
}

def resolve_external_provider_config(
    address: str,
    provider: Optional[str] = None,
    imap_host: Optional[str] = None,
    imap_port: Optional[int] = None,
    smtp_host: Optional[str] = None,
    smtp_port: Optional[int] = None,
) -> Dict[str, Any]:
    addr = address.strip().lower()
    dom = addr.split("@", 1)[1] if "@" in addr else ""

    detected = provider or "custom"
    if not provider or provider == "auto":
        for p_id, cfg in EXTERNAL_PROVIDERS.items():
            if dom in cfg["domains"]:
                detected = p_id
                break

    base_cfg = EXTERNAL_PROVIDERS.get(detected, EXTERNAL_PROVIDERS["custom"])
    if dom == "126.com":
        default_imap, default_smtp = "imap.126.com", "smtp.126.com"
    elif dom == "yeah.net":
        default_imap, default_smtp = "imap.yeah.net", "smtp.yeah.net"
    else:
        default_imap = base_cfg["imap_host"] or (f"imap.{dom}" if dom else "")
        default_smtp = base_cfg["smtp_host"] or (f"smtp.{dom}" if dom else "")

    return {
        "provider": detected,
        "imap_host": (imap_host or "").strip() or default_imap,
        "imap_port": int(imap_port or base_cfg["imap_port"] or 993),
        "smtp_host": (smtp_host or "").strip() or default_smtp,
        "smtp_port": int(smtp_port or base_cfg["smtp_port"] or 465),
    }

_CGNAT_NET = ipaddress.ip_network("100.64.0.0/10")
_BENCHMARK_NET = ipaddress.ip_network("198.18.0.0/15")


def _is_disallowed_ip(ip_obj) -> bool:
    if (
        not ip_obj.is_global
        or ip_obj.is_loopback
        or ip_obj.is_private
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True
    if isinstance(ip_obj, ipaddress.IPv4Address):
        if ip_obj in _CGNAT_NET or ip_obj in _BENCHMARK_NET:
            return True
    elif isinstance(ip_obj, ipaddress.IPv6Address):
        if ip_obj.ipv4_mapped is not None and _is_disallowed_ip(ip_obj.ipv4_mapped):
            return True
        if ip_obj.sixtofour is not None and _is_disallowed_ip(ip_obj.sixtofour):
            return True
        if ip_obj.teredo is not None:
            server_ip, client_ip = ip_obj.teredo
            if _is_disallowed_ip(server_ip) or _is_disallowed_ip(client_ip):
                return True
    return False


def validate_external_mail_endpoint(host: str, port: int) -> List[str]:
    """Validate external IMAP/SMTP hostname and port against SSRF/private networks and return safe resolved IPs."""
    clean_host = (host or "").strip().strip("[]").rstrip(".")
    if (
        not clean_host
        or len(clean_host) > 253
        or any(ord(c) <= 0x20 or ord(c) >= 0x7F for c in clean_host)
        or any(bad in clean_host for bad in ("/", "\\", "@", ":", "?", "#"))
    ):
        raise HTTPException(status_code=400, detail="邮件服务器主机名格式无效")

    low_host = clean_host.lower()
    if low_host == "localhost" or low_host.endswith((".localhost", ".local", ".internal", ".arpa")):
        if os.environ.get("PRISM_ALLOW_PRIVATE_MAIL_HOSTS", "").strip() != "1":
            raise HTTPException(status_code=400, detail="不允许连接本机或内网保留主机名")

    allowed_ports_raw = os.environ.get("PRISM_ALLOWED_MAIL_PORTS", "143,993,465,587,2525")
    allowed_ports = {int(p.strip()) for p in allowed_ports_raw.split(",") if p.strip().isdigit()}
    if int(port) not in allowed_ports:
        raise HTTPException(status_code=400, detail=f"不支持的邮件服务端口: {port}")

    allow_private = os.environ.get("PRISM_ALLOW_PRIVATE_MAIL_HOSTS", "").strip() == "1"
    try:
        addr_infos = socket.getaddrinfo(clean_host, int(port), type=socket.SOCK_STREAM)
    except socket.gaierror:
        raise HTTPException(status_code=400, detail=f"无法解析邮件服务器主机名: {clean_host}")

    if not addr_infos:
        raise HTTPException(status_code=400, detail=f"未解析到可用的服务器地址: {clean_host}")

    validated_ips: List[str] = []
    for _, _, _, _, sockaddr in addr_infos:
        ip_str = sockaddr[0]
        try:
            ip_obj = ipaddress.ip_address(ip_str)
        except ValueError:
            ip_obj = ipaddress.ip_address(ip_str.split("%", 1)[0])
        if not allow_private and _is_disallowed_ip(ip_obj):
            raise HTTPException(status_code=400, detail="不允许连接内网、回环或保留地址")
        if ip_str not in validated_ips:
            validated_ips.append(ip_str)
    return validated_ips or [clean_host]


def _connect_validated_ips(validated_ips, port: int, timeout: float, source_address=None):
    ips = [validated_ips] if isinstance(validated_ips, str) else list(validated_ips)
    last_err: Optional[Exception] = None
    for ip_str in ips:
        try:
            return socket.create_connection((ip_str, int(port)), timeout, source_address)
        except OSError as err:
            last_err = err
    if last_err is not None:
        raise last_err
    raise OSError("No validated IP addresses available to connect")


class SafeIMAP4_SSL(imaplib.IMAP4_SSL):
    def __init__(self, host: str, port: int, validated_ips, ssl_context: ssl.SSLContext, timeout: float = 15):
        self._validated_ips = validated_ips
        self._sni_host = host
        super().__init__(host=host, port=port, ssl_context=ssl_context, timeout=timeout)

    def _create_socket(self, timeout):
        sock = _connect_validated_ips(self._validated_ips, self.port, timeout)
        return self.ssl_context.wrap_socket(sock, server_hostname=self._sni_host)


class SafeSMTP_SSL(smtplib.SMTP_SSL):
    def __init__(self, host: str, port: int, validated_ips, context: ssl.SSLContext, timeout: float = 20):
        self._validated_ips = validated_ips
        self._sni_host = host
        super().__init__(host=host, port=port, timeout=timeout, context=context)

    def _get_socket(self, host, port, timeout):
        new_socket = _connect_validated_ips(self._validated_ips, port, timeout, self.source_address)
        return self.context.wrap_socket(new_socket, server_hostname=self._sni_host)


class SafeSMTP(smtplib.SMTP):
    def __init__(self, host: str, port: int, validated_ips, timeout: float = 20):
        self._validated_ips = validated_ips
        super().__init__(host=host, port=port, timeout=timeout)

    def _get_socket(self, host, port, timeout):
        return _connect_validated_ips(self._validated_ips, port, timeout, self.source_address)


def test_external_mailbox_connection(
    address: str,
    password: str,
    imap_host: str,
    imap_port: int = 993,
    smtp_host: str = "",
    smtp_port: int = 465,
    test_smtp: bool = True
) -> Dict[str, Any]:
    """Verify IMAP login (and optionally SMTP login) for an external email account."""
    clean_pwd = password.strip()
    # For Gmail/iCloud 16-char app passwords, users sometimes paste with spaces like "abcd efgh ijkl mnop"
    if imap_host in ("imap.gmail.com", "smtp.gmail.com") and len(clean_pwd.replace(" ", "")) == 16:
        clean_pwd = clean_pwd.replace(" ", "")

    imap_ip = validate_external_mail_endpoint(imap_host, int(imap_port))
    smtp_ip = validate_external_mail_endpoint(smtp_host, int(smtp_port)) if (test_smtp and smtp_host) else ""
    ssl_ctx = ssl.create_default_context()

    inbox_count = 0
    try:
        imap = SafeIMAP4_SSL(imap_host, int(imap_port), imap_ip, ssl_ctx, timeout=12)
        imap.login(address, clean_pwd)
        try:
            imap._simple_command("ID", '("name" "PrismMail" "version" "3.1" "vendor" "PrismMail")')
        except Exception:
            pass
        typ, data = imap.select("INBOX", readonly=True)
        if typ == "OK" and data and data[0]:
            try:
                inbox_count = int(data[0].decode("utf-8", errors="ignore"))
            except Exception:
                pass
        imap.logout()
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(
            status_code=400,
            detail=f"IMAP 收信服务器 ({imap_host}:{imap_port}) 连接或认证失败 ({type(e).__name__})，请检查主机名、端口及授权码/应用专用密码"
        )

    if test_smtp and smtp_host:
        try:
            if int(smtp_port) == 465:
                with SafeSMTP_SSL(smtp_host, int(smtp_port), smtp_ip, ssl_ctx, timeout=12) as s:
                    s.login(address, clean_pwd)
            else:
                with SafeSMTP(smtp_host, int(smtp_port), smtp_ip, timeout=12) as s:
                    s.ehlo()
                    s.starttls(context=ssl_ctx)
                    s.ehlo()
                    s.login(address, clean_pwd)
        except HTTPException:
            raise
        except Exception as e:
            raise HTTPException(
                status_code=400,
                detail=f"IMAP 连接成功，但 SMTP 发信服务器 ({smtp_host}:{smtp_port}) 连接或认证失败 ({type(e).__name__})"
            )

    return {
        "status": "ok",
        "imap_ok": True,
        "smtp_ok": bool(test_smtp and smtp_host),
        "inbox_total": inbox_count,
        "clean_password": clean_pwd,
        "message": f"连接验证通过（收件箱共 {inbox_count} 封邮件）"
    }

_ext_sync_lock = threading.Lock()
_last_ext_sync_ts: float = 0.0
_ext_mb_locks_guard = threading.Lock()
_ext_mb_locks: Dict[int, threading.Lock] = {}
_ext_mb_last_sync_ts: Dict[int, float] = {}
EXT_TARGETED_SYNC_MIN_INTERVAL_SEC = 5.0

# 外部邮箱同步失败退避（进程内状态，与 _ext_mb_last_sync_ts 同风格；重启清零可接受，
# 因为退避的目的是避免守护进程每 45 秒对已失效凭据无限重试登录触发服务商锁号）。
# 认证失败：5min → 15min → 1h 封顶指数退避；普通错误：连续失败 3 次后退避 5min。
_ext_mb_backoff: Dict[int, Dict[str, Any]] = {}
_ext_mb_backoff_guard = threading.Lock()
EXT_AUTH_BACKOFF_BASE_SEC = 300.0
EXT_AUTH_BACKOFF_MAX_SEC = 3600.0
EXT_GENERIC_FAILURE_THRESHOLD = 3
EXT_GENERIC_BACKOFF_SEC = 300.0

_AUTH_ERROR_HINTS = (
    "authenticationfailed",
    "authentication failed",
    "invalid credentials",
    "login failed",
    "login failure",
    "invalid login",
    "bad credentials",
    "credentials rejected",
    "auth failed",
    "authorization failed",
    "password expired",
    "app password",
    "授权码",
    "密码错误",
    "登录失败",
    "认证失败",
)


def _is_imap_auth_error(exc: BaseException, stage: str = "") -> bool:
    """区分认证失败与普通网络/协议错误。

    login 阶段抛出的 imaplib.IMAP4.error 基本就是服务端拒绝凭据（网络问题
    在连接阶段就以 OSError/SSL 错误形式抛出，不会走到 login）；其他阶段则
    靠错误文本关键词判定。
    """
    text = str(exc).lower()
    if any(hint in text for hint in _AUTH_ERROR_HINTS):
        return True
    if stage == "login" and isinstance(exc, imaplib.IMAP4.error):
        return True
    return False


def _ext_backoff_remaining(mailbox_id: int) -> float:
    """返回该邮箱剩余退避秒数（0 表示可同步）。"""
    with _ext_mb_backoff_guard:
        state = _ext_mb_backoff.get(mailbox_id)
        if not state:
            return 0.0
        return max(0.0, float(state.get("until", 0.0)) - time.time())


def _record_ext_sync_failure(mailbox_id: int, is_auth: bool) -> float:
    """记录一次同步失败，返回本次退避秒数（0 表示不退避）。"""
    now_ts = time.time()
    with _ext_mb_backoff_guard:
        state = _ext_mb_backoff.setdefault(
            mailbox_id, {"auth_failures": 0, "failures": 0, "until": 0.0, "kind": ""}
        )
        if is_auth:
            state["auth_failures"] = int(state.get("auth_failures", 0)) + 1
            delay = min(
                EXT_AUTH_BACKOFF_BASE_SEC * (3 ** (state["auth_failures"] - 1)),
                EXT_AUTH_BACKOFF_MAX_SEC,
            )
            state["kind"] = "auth"
        else:
            state["failures"] = int(state.get("failures", 0)) + 1
            delay = (
                EXT_GENERIC_BACKOFF_SEC
                if state["failures"] >= EXT_GENERIC_FAILURE_THRESHOLD
                else 0.0
            )
            if delay:
                state["kind"] = "error"
        if delay:
            state["until"] = now_ts + delay
        return delay


def _clear_ext_sync_backoff(mailbox_id: int) -> None:
    with _ext_mb_backoff_guard:
        _ext_mb_backoff.pop(mailbox_id, None)


def _get_ext_mailbox_lock(mailbox_id: int) -> threading.Lock:
    with _ext_mb_locks_guard:
        lock = _ext_mb_locks.get(mailbox_id)
        if lock is None:
            lock = threading.Lock()
            _ext_mb_locks[mailbox_id] = lock
        return lock


def _read_imap_uidvalidity(imap) -> str:
    """Retrieve the INBOX UIDVALIDITY; refuse an ambiguous UID namespace."""
    typ, values = imap.response("UIDVALIDITY")
    value = values[0] if values else None
    raw = value.decode("ascii", errors="ignore") if isinstance(value, bytes) else str(value or "")
    uidvalidity = raw.strip()
    if typ is None or not uidvalidity.isascii() or not uidvalidity.isdecimal() or int(uidvalidity) < 1:
        raise RuntimeError("IMAP server did not provide a valid UIDVALIDITY")
    return uidvalidity


def sync_single_external_mailbox(
    db: Session,
    mb: Mailbox,
    max_fetch: int = 40,
    mode: str = "hybrid",
    force: bool = False,
) -> int:
    """Pull messages via IMAP with newest-first priority and non-starving cursor backfill.

    force=True 表示用户手动同步，可绕过失败退避一次（凭据刚更新时不用干等）；
    守护进程与自动同步不传 force，受退避约束。
    """
    ext_pwd = mb.get_auth_password()
    if not mb.is_external or not mb.imap_host or not ext_pwd:
        return 0

    mb_lock = _get_ext_mailbox_lock(mb.id)
    new_count = 0
    stage = "connect"
    with mb_lock:
        if not force:
            remaining = _ext_backoff_remaining(mb.id)
            if remaining > 0:
                with _ext_mb_backoff_guard:
                    kind = str((_ext_mb_backoff.get(mb.id) or {}).get("kind") or "error")
                mb.sync_status = f"backoff: {kind} failure, retry in {int(remaining)}s"[:100]
                try:
                    db.commit()
                except Exception:
                    db.rollback()
                return 0
        _ext_mb_last_sync_ts[mb.id] = time.time()
        try:
            imap_ip = validate_external_mail_endpoint(mb.imap_host, int(mb.imap_port or 993))
            ssl_ctx = ssl.create_default_context()
            imap = SafeIMAP4_SSL(mb.imap_host, int(mb.imap_port or 993), imap_ip, ssl_ctx, timeout=15)
            stage = "login"
            imap.login(mb.address, ext_pwd)
            stage = "sync"
            # 登录成功即证明凭据有效，清零退避计数。
            _clear_ext_sync_backoff(mb.id)
            try:
                imap._simple_command("ID", '("name" "PrismMail" "version" "3.1" "vendor" "PrismMail")')
            except Exception:
                pass

            typ, _ = imap.select("INBOX", readonly=True)
            if typ != "OK":
                imap.logout()
                return 0

            uidvalidity = _read_imap_uidvalidity(imap)
            previous_uidvalidity = (mb.imap_uidvalidity or "").strip()
            uidvalidity_changed = bool(previous_uidvalidity and previous_uidvalidity != uidvalidity)
            sync_history = bool(getattr(mb, "sync_history", True))
            if not previous_uidvalidity:
                # Migrate old unversioned keys and cached MIME paths once so an existing
                # inbox is not duplicated at upgrade time.
                legacy_prefix = f"imap:{mb.id}:"
                legacy_rows = db.query(Mail).filter(
                    Mail.mailbox_id == mb.id,
                    Mail.maildir_key.like(f"{legacy_prefix}%"),
                ).all()
                for row in legacy_rows:
                    legacy_uid = (row.maildir_key or "")[len(legacy_prefix):]
                    if legacy_uid.isascii() and legacy_uid.isdecimal():
                        row.maildir_key = f"{legacy_prefix}{uidvalidity}:{legacy_uid}"
                        legacy_cache = os.path.join(ATTACHMENT_CACHE_DIR, f"imap_{mb.id}_{legacy_uid}.eml")
                        versioned_cache = os.path.join(ATTACHMENT_CACHE_DIR, f"imap_{mb.id}_{uidvalidity}_{legacy_uid}.eml")
                        if os.path.isfile(legacy_cache) and not os.path.exists(versioned_cache):
                            try:
                                os.replace(legacy_cache, versioned_cache)
                                if row.maildir_path == legacy_cache:
                                    row.maildir_path = versioned_cache
                            except OSError:
                                pass
            elif uidvalidity_changed:
                # Reset historical cursor & baseline cleanly inside the new UIDVALIDITY namespace.
                mb.imap_backfill_cursor = 0
                mb.imap_min_uid = -1
            # UIDVALIDITY changes are a new UID namespace; preserve old messages
            # and their cached MIME data instead of reusing their identifiers.
            mb.imap_uidvalidity = uidvalidity
            if previous_uidvalidity != uidvalidity:
                db.commit()

            typ, search_data = imap.uid("search", None, "ALL")
            if typ != "OK" or not search_data or not search_data[0]:
                if not sync_history and (mb.imap_min_uid is None or int(mb.imap_min_uid) < 0 or uidvalidity_changed):
                    mb.imap_min_uid = 0
                    mb.imap_backfill_cursor = 0
                mb.sync_status = "ok"
                mb.last_synced_at = datetime.now(timezone.utc).replace(tzinfo=None)
                db.commit()
                imap.logout()
                return 0

            all_uids = search_data[0].split()
            parsed_uids: List[str] = []
            for raw_uid in all_uids:
                uid_str = (raw_uid.decode("utf-8", errors="ignore") if isinstance(raw_uid, bytes) else str(raw_uid)).strip()
                if uid_str.isascii() and uid_str.isdecimal():
                    parsed_uids.append(uid_str)

            if not parsed_uids:
                if not sync_history and (mb.imap_min_uid is None or int(mb.imap_min_uid) < 0 or uidvalidity_changed):
                    mb.imap_min_uid = 0
                    mb.imap_backfill_cursor = 0
                mb.sync_status = "ok"
                mb.last_synced_at = datetime.now(timezone.utc).replace(tzinfo=None)
                db.commit()
                imap.logout()
                return 0

            existing_keys = {
                row[0]
                for row in db.query(Mail.maildir_key).filter(Mail.mailbox_id == mb.id).all()
                if row[0]
            }

            min_uid_cutoff = -1
            effective_mode = mode
            if not sync_history:
                effective_mode = "realtime"
                if mb.imap_min_uid is None or int(mb.imap_min_uid) < 0 or uidvalidity_changed:
                    key_prefix = f"imap:{mb.id}:{uidvalidity}:"
                    existing_numeric_uids = []
                    for k in existing_keys:
                        if k.startswith(key_prefix):
                            suffix = k[len(key_prefix):]
                            if suffix.isascii() and suffix.isdecimal():
                                existing_numeric_uids.append(int(suffix))
                    if (not uidvalidity_changed) and existing_numeric_uids:
                        mb.imap_min_uid = max(existing_numeric_uids)
                    else:
                        mb.imap_min_uid = max(int(u) for u in parsed_uids)
                    mb.imap_backfill_cursor = max(int(mb.imap_backfill_cursor or 0), int(mb.imap_min_uid))
                    db.commit()
                min_uid_cutoff = int(mb.imap_min_uid)

            missing_uids: List[str] = []
            for uid_str in parsed_uids:
                if not sync_history and int(uid_str) <= min_uid_cutoff:
                    continue
                key = f"imap:{mb.id}:{uidvalidity}:{uid_str}"
                if key not in existing_keys:
                    missing_uids.append(uid_str)

            missing_uids.sort(key=int)
            cap = max(1, int(max_fetch))
            backfill_selected: List[str] = []
            if len(missing_uids) <= cap:
                selected_uids = list(reversed(missing_uids))
                backfill_selected = list(missing_uids)
            elif effective_mode == "realtime":
                selected_uids = list(reversed(missing_uids[-cap:]))
            elif effective_mode == "backfill":
                cursor = int(mb.imap_backfill_cursor or 0)
                after_cursor = [u for u in missing_uids if int(u) > cursor]
                pool = after_cursor if after_cursor else missing_uids
                selected_uids = pool[:cap]
                backfill_selected = list(selected_uids)
            else:
                # Hybrid mode: prioritize newest arrivals for OTP latency while reserving
                # a dedicated cursor-driven backfill slice so old backlog always drains.
                backfill_quota = 0 if cap == 1 else max(1, cap // 4)
                realtime_quota = cap - backfill_quota
                newest_slice = list(reversed(missing_uids[-realtime_quota:]))
                older_missing = missing_uids[:-realtime_quota]
                cursor = int(mb.imap_backfill_cursor or 0)
                after_cursor = [u for u in older_missing if int(u) > cursor]
                pool = after_cursor if after_cursor else older_missing
                backfill_slice = pool[:backfill_quota]
                selected_uids = newest_slice + backfill_slice
                backfill_selected = list(backfill_slice)

            # 推送判定用的 backfill 片集合：只有 backfill 模式、或 hybrid 且
            # 缺失量超过 cap 时的 backfill 切片才算历史回填。missing<=cap 时
            # backfill_selected 含全部缺失（含刚到的新邮件），不能据此判定，
            # 那种情况靠推送的新鲜度窗口挡历史信。
            if effective_mode == "backfill" or (
                effective_mode == "hybrid" and len(missing_uids) > cap
            ):
                push_backfill_uids = set(backfill_selected)
            else:
                push_backfill_uids = set()

            completed_uids: set[str] = set()
            failed_uids: List[str] = []
            for uid_str in selected_uids:
                try:
                    typ, fetch_data = imap.uid("fetch", uid_str, "(BODY.PEEK[] FLAGS INTERNALDATE)")
                    if typ != "OK" or not fetch_data:
                        failed_uids.append(uid_str)
                        continue

                    raw_bytes = None
                    flags_str = ""
                    for item in fetch_data:
                        if isinstance(item, tuple) and len(item) >= 2:
                            header_info = item[0].decode("utf-8", errors="ignore") if isinstance(item[0], bytes) else str(item[0])
                            flags_str += " " + header_info
                            if isinstance(item[1], bytes):
                                raw_bytes = item[1]

                    if not raw_bytes:
                        completed_uids.add(uid_str)
                        continue

                    msg = email.message_from_bytes(raw_bytes, policy=policy.default)
                    subject = str(msg.get("Subject", "(无主题)") or "(无主题)").strip()
                    sender = str(msg.get("From", "Unknown") or "Unknown").strip()
                    recipient = str(msg.get("To", mb.address) or mb.address).strip()
                    recipient_address, recipient_domain = extract_original_recipient(
                        msg, mb.address
                    )
                    msg_id = str(msg.get("Message-ID", "") or "").strip()
                    date_str = str(msg.get("Date", "") or "").strip()

                    internal_dt = _parse_imap_internaldate(flags_str)
                    mail_date, received_date = _resolve_mail_timestamps(
                        date_str,
                        server_received_at=internal_dt,
                        fallback_to_header_for_received=True,
                    )

                    body_text, body_html, attachments = extract_mime_bodies_and_attachments(msg)
                    preview = build_clean_preview(body_text, body_html)

                    tags = []
                    codes = extract_verification_codes(subject, body_text)
                    if codes:
                        tags.append("验证码")
                    if "invoice" in subject.lower() or "账单" in subject or "receipt" in subject.lower():
                        tags.append("账单")
                    if "dmarc" in subject.lower():
                        tags.append("DMARC")
                    if "test" in subject.lower():
                        tags.append("测试")
                    tags = _merge_tags(
                        tags,
                        recipient_classification_tags(recipient_address, recipient_domain),
                    )

                    is_seen = "\\Seen" in flags_str or "\\seen" in flags_str.lower()

                    cached_eml_path = f"imap://{mb.imap_host}/INBOX/{uid_str}"
                    if attachments and raw_bytes:
                        try:
                            safe_uid = re.sub(r"[^A-Za-z0-9._-]", "_", uid_str)
                            local_eml = os.path.join(ATTACHMENT_CACHE_DIR, f"imap_{mb.id}_{uidvalidity}_{safe_uid}.eml")
                            _write_private_bytes(local_eml, raw_bytes)
                            cached_eml_path = local_eml
                        except Exception:
                            pass

                    mail_entry = Mail(
                        mailbox_id=mb.id,
                        folder="inbox",
                        sender=sender,
                        recipient=recipient,
                        recipient_address=recipient_address,
                        recipient_domain=recipient_domain,
                        subject=subject,
                        preview=preview,
                        body_html=body_html,
                        body_text=body_text,
                        has_attachments=bool(attachments),
                        attachments_json=json.dumps(attachments, ensure_ascii=False),
                        is_read=is_seen,
                        is_deleted=False,
                        tags_json=json.dumps(tags, ensure_ascii=False),
                        maildir_key=f"imap:{mb.id}:{uidvalidity}:{uid_str}",
                        maildir_path=cached_eml_path,
                        message_id=msg_id,
                        created_at=mail_date,
                        received_at=received_date,
                    )
                    try:
                        db.add(mail_entry)
                        db.flush()
                        # 推送 outbox 与入库同事务；backfill 片不推，历史信
                        # 被新鲜度窗口挡住。入队失败只降级不推，不影响入库。
                        enqueue_push_for_mail(
                            db, mail_entry,
                            is_backfill=uid_str in push_backfill_uids,
                        )
                        db.commit()
                        new_count += 1
                    except IntegrityError:
                        # 已入库（唯一键冲突）视为完成，不重复拉取。
                        db.rollback()
                    except Exception:
                        # 其他 DB 错误必须 rollback，否则 session 进入
                        # pending-rollback 状态，后续所有邮件/邮箱全失败。
                        # 该 UID 不算完成，留待下轮重试。
                        db.rollback()
                        raise
                    completed_uids.add(uid_str)
                except Exception as inner_e:
                    db.rollback()
                    failed_uids.append(uid_str)
                    print(f"IMAP fetch UID {uid_str} notice ({mb.address}): {inner_e}")

            backfill_completed = [int(u) for u in backfill_selected if u in completed_uids]
            if backfill_completed:
                if len(missing_uids) <= cap and len(completed_uids) == len(missing_uids):
                    mb.imap_backfill_cursor = max(int(mb.imap_backfill_cursor or 0), max(backfill_completed))
                else:
                    mb.imap_backfill_cursor = max(backfill_completed)

            if failed_uids:
                sample_failed = ", ".join(failed_uids[:3])
                mb.sync_status = f"partial_error: {len(failed_uids)}/{len(selected_uids)} failed (UID {sample_failed})"[:100]
            else:
                mb.sync_status = "ok"
            mb.last_synced_at = datetime.now(timezone.utc).replace(tzinfo=None)
            db.commit()
            _ext_mb_last_sync_ts[mb.id] = time.time()
            try:
                imap.logout()
            except Exception:
                pass
        except Exception as e:
            db.rollback()
            is_auth = _is_imap_auth_error(e, stage)
            delay = _record_ext_sync_failure(mb.id, is_auth)
            kind = "auth_error" if is_auth else "error"
            mb.sync_status = f"{kind}: {str(e)[:60]}"[:100]
            if delay:
                mb.sync_status = f"backoff: {kind}, retry in {int(delay)}s ({str(e)[:40]})"[:100]
            try:
                db.commit()
            except Exception:
                db.rollback()
            print(f"External IMAP sync error ({mb.address}): {e} (backoff {int(delay)}s)")

    return new_count


def backfill_single_external_mailbox(db: Session, mb: Mailbox, max_fetch: int = 40) -> int:
    """Advance historical IMAP backfill for a single external mailbox using its cursor."""
    if not getattr(mb, "sync_history", True):
        return 0
    return sync_single_external_mailbox(db, mb, max_fetch=max_fetch, mode="backfill")


def sync_all_external_mailboxes(force: bool = False) -> int:
    global _last_ext_sync_ts
    now_ts = time.time()
    if not force and (now_ts - _last_ext_sync_ts) < 15.0:
        return 0
    if not _ext_sync_lock.acquire(blocking=False):
        return 0
    total_new = 0
    try:
        _last_ext_sync_ts = time.time()
        with SessionLocal() as ext_db:
            ext_mbs = ext_db.query(Mailbox).filter(Mailbox.is_external == True).all()
            for mb in ext_mbs:
                try:
                    total_new += sync_single_external_mailbox(
                        ext_db, mb, max_fetch=40, mode="hybrid", force=force
                    )
                except Exception as e:
                    # 单个邮箱异常不能堵死本轮剩余邮箱。
                    ext_db.rollback()
                    print(f"External IMAP sync skipped mailbox ({mb.address}): {e}")
    finally:
        _ext_sync_lock.release()
    return total_new


def backfill_all_external_mailboxes(max_fetch: int = 30) -> int:
    """Background historical backfill pass across external mailboxes."""
    total_new = 0
    with SessionLocal() as ext_db:
        ext_mbs = ext_db.query(Mailbox).filter(Mailbox.is_external == True).all()
        for mb in ext_mbs:
            try:
                total_new += backfill_single_external_mailbox(ext_db, mb, max_fetch=max_fetch)
            except Exception as e:
                ext_db.rollback()
                print(f"External IMAP backfill skipped mailbox ({mb.address}): {e}")
    return total_new


def _sync_user_maildir(db: Session, user: User, force: bool = False, sync_external: Optional[bool] = None) -> None:
    """Sync Maildir scoped to `user` (full scan for admin, owned-address scan for members)."""
    if is_user_admin(user):
        sync_maildir_to_db(db, force=force, sync_external=sync_external)
        return
    local_addrs = [
        r[0]
        for r in db.query(Mailbox.address)
        .filter(Mailbox.owner_id == user.id, Mailbox.is_external == False)
        .all()
    ]
    if local_addrs:
        sync_maildir_to_db(db, force=force, sync_external=False, allowed_addresses=local_addrs)
    if force and sync_external is not False:
        ext_mbs = (
            db.query(Mailbox)
            .filter(Mailbox.owner_id == user.id, Mailbox.is_external == True)
            .all()
        )
        for mb in ext_mbs:
            try:
                sync_single_external_mailbox(db, mb, max_fetch=20, mode="realtime")
            except Exception:
                db.rollback()


def sync_target_external_mailboxes_for_agent(
    db: Session,
    mailbox_id: Optional[int] = None,
    address: Optional[str] = None,
    domain: Optional[str] = None,
    allowed_addresses: Optional[List[str]] = None,
    min_interval_sec: float = EXT_TARGETED_SYNC_MIN_INTERVAL_SEC,
    owner_user_id: Optional[int] = None,
    owner_is_admin: bool = True,
) -> int:
    """Sync only explicitly targeted external mailbox(es) with per-mailbox rate limiting."""
    q = db.query(Mailbox).filter(Mailbox.is_external == True)
    if owner_user_id is not None:
        if owner_is_admin:
            q = q.filter(or_(Mailbox.owner_id == int(owner_user_id), Mailbox.owner_id.is_(None)))
        else:
            q = q.filter(Mailbox.owner_id == int(owner_user_id))
    has_narrow_target = False
    if mailbox_id:
        q = q.filter(Mailbox.id == mailbox_id)
        has_narrow_target = True
    elif address:
        addr = address.strip().lower()
        if "@" in addr:
            q = q.filter(Mailbox.address == addr)
        else:
            q = q.filter(Mailbox.prefix == addr)
        has_narrow_target = True
    elif domain:
        dom = domain.strip().lower()
        q = q.join(Domain).filter(Domain.name == dom)
        has_narrow_target = True
    elif allowed_addresses is not None and len(allowed_addresses) <= 3:
        if not allowed_addresses:
            return 0
        q = q.filter(Mailbox.address.in_(allowed_addresses))
        has_narrow_target = True

    if not has_narrow_target:
        if owner_user_id is not None and not owner_is_admin:
            return 0
        if (time.time() - _last_ext_sync_ts) >= 15.0:
            threading.Thread(
                target=sync_all_external_mailboxes,
                kwargs={"force": False},
                daemon=True,
            ).start()
        return 0

    if allowed_addresses:
        q = q.filter(Mailbox.address.in_(allowed_addresses))

    targets = q.all()
    if not targets:
        return 0

    synced_total = 0
    now_ts = time.time()
    now_utc = datetime.now(timezone.utc).replace(tzinfo=None)
    for mb in targets:
        recent_in_proc = (
            mb.id in _ext_mb_last_sync_ts
            and (now_ts - _ext_mb_last_sync_ts[mb.id]) < min_interval_sec
        )
        recent_in_db = (
            mb.last_synced_at is not None
            and (now_utc - mb.last_synced_at).total_seconds() < min_interval_sec
        )
        if recent_in_proc or recent_in_db:
            continue
        if _get_ext_mailbox_lock(mb.id).locked():
            continue
        try:
            synced_total += sync_single_external_mailbox(db, mb, max_fetch=20, mode="realtime")
        except Exception as e:
            db.rollback()
            print(f"External IMAP targeted sync skipped mailbox ({mb.address}): {e}")
    return synced_total


def _external_imap_daemon_loop():
    while True:
        time.sleep(45)
        try:
            with SessionLocal() as sweep_db:
                sweep_expired_temp_mailboxes(
                    sweep_db,
                    deprovision_fn=deprovision_system_mailbox,
                    cleanup_cache_fn=_cleanup_mail_cache_files,
                )
        except Exception as e:
            print("Temp mailbox sweep notice:", e)
        try:
            sync_all_external_mailboxes(force=False)
            backfill_all_external_mailboxes(max_fetch=30)
        except Exception as e:
            print("External IMAP daemon notice:", e)


_startup_guard_lock = threading.Lock()
_local_bootstrap_done = False
_imap_daemon_started = False
_push_worker_started = False


def _run_initial_local_bootstrap_once() -> None:
    """Idempotently upgrade legacy Dovecot entries, sync local Maildir, and heal local mailboxes."""
    global _local_bootstrap_done
    if os.environ.get("PRISM_DISABLE_BACKGROUND_SYNC", "").strip() == "1":
        return
    with _startup_guard_lock:
        if _local_bootstrap_done:
            return
        _local_bootstrap_done = True
    _upgrade_legacy_dovecot_passwords()
    with SessionLocal() as db_session:
        sync_maildir_to_db(db_session, force=False)
        try:
            backfill_recipient_classification(db_session)
        except Exception as e:
            db_session.rollback()
            print("Recipient classification backfill notice:", e)
        for mb_item in db_session.query(Mailbox).all():
            if mb_item.domain and not mb_item.is_external and not getattr(mb_item.domain, "is_external", False):
                provision_system_mailbox(mb_item.domain.name, mb_item.prefix)


def _start_background_imap_daemon_once() -> None:
    """Start the background external-IMAP polling thread inside FastAPI lifespan (once per process)."""
    global _imap_daemon_started
    if os.environ.get("PRISM_DISABLE_BACKGROUND_SYNC", "").strip() == "1":
        return
    with _startup_guard_lock:
        if _imap_daemon_started:
            return
        _imap_daemon_started = True
    threading.Thread(target=_external_imap_daemon_loop, daemon=True, name="prism_ext_imap_daemon").start()


def _start_background_push_worker_once() -> None:
    """Start the push-outbox dispatch thread inside FastAPI lifespan (once per process).

    与 IMAP 守护同风格。未配置任何渠道时 worker 只做廉价轮询（pending 为空
    即睡），这样之后配好渠道、或重启后有遗留 pending，都能直接接上。
    """
    global _push_worker_started
    if os.environ.get("PRISM_DISABLE_BACKGROUND_SYNC", "").strip() == "1":
        return
    if os.environ.get("PRISM_PUSH_DISABLE_WORKER", "").strip() == "1":
        return
    with _startup_guard_lock:
        if _push_worker_started:
            return
        _push_worker_started = True
    threading.Thread(target=push_worker_loop, daemon=True, name="prism_push_worker").start()


# Run cheap local file/DB bootstrap safely (background daemon starts in FastAPI lifespan)
_run_initial_local_bootstrap_once()

# ----------------- SYSTEM & BRANDING -----------------
@app.get("/api/edition")
def get_edition():
    return {
        "edition": "personal_multi_domain",
        "version": "3.1.0",
        "features": [
            "multi_domain",
            "domain_mailboxes",
            "unified_inbox",
            "agent_harness_api",
            "dns_guide",
            "real_postfix_smtp",
            "real_maildir_sync"
        ]
    }

@app.get("/api/org/branding")
def get_branding():
    return {
        "name": "PrismMail",
        "title": "PrismMail",
        "tagline": "Multi-Domain Mail Workstation & Agent API",
        "logo": "/favicon.svg",
        "favicon": "/favicon.svg"
    }

@app.get("/api/appearance/effective")
@app.get("/api/user/appearance")
def get_appearance(request: Request, db: Session = Depends(get_db)):
    user = require_current_user(request, db)
    return {
        "theme": user.theme_mode if user else "dark",
        "primary_color": "#6366f1"
    }

@app.get("/api/announcement/active")
def get_announcement():
    return None

# ----------------- USER PROFILE -----------------
@app.get("/api/user/profile")
def get_profile(request: Request, db: Session = Depends(get_db)):
    user = require_current_user(request, db)
    adm = is_user_admin(user)
    mb_ids = get_user_accessible_mailbox_ids(db, user)
    if adm:
        domain_count = db.query(Domain).filter(Domain.is_external == False).count()
    else:
        grants = get_user_temp_grants(db, user)
        owned_dom_ids = {
            r[0] for r in db.query(Mailbox.domain_id).filter(Mailbox.owner_id == user.id).distinct().all()
        } if mb_ids else set()
        domain_count = len(owned_dom_ids | {g["domain_id"] for g in grants})
    total_mails = (
        db.query(Mail).filter(Mail.is_deleted == False, Mail.mailbox_id.in_(mb_ids)).count()
        if mb_ids else 0
    )

    return {
        "id": user.id,
        "username": user.username,
        "display_name": user.display_name,
        "email": user.email,
        "avatar": user.avatar,
        "role": user.role,
        "is_admin": adm,
        "stats": {
            "domains": domain_count,
            "mailboxes": len(mb_ids),
            "total_mails": total_mails
        }
    }

# ----------------- DOMAINS & MAILBOXES -----------------
class DomainCreate(BaseModel):
    name: str
    description: Optional[str] = ""

@app.get("/api/domains")
def list_domains(request: Request, db: Session = Depends(get_db)):
    user = require_current_user(request, db)
    adm = is_user_admin(user)
    _sync_user_maildir(db, user)
    grants = get_user_temp_grants(db, user)
    grant_by_dom = {g["domain_id"]: g for g in grants}
    cap = get_admin_cap(user=user)
    owned_mbs = (
        db.query(Mailbox)
        .filter(owned_mailbox_filter(user))
        .order_by(Mailbox.sort_order.asc(), Mailbox.id.asc())
        .all()
    )
    mbs_by_dom: Dict[int, List[Mailbox]] = {}
    for m in owned_mbs:
        mbs_by_dom.setdefault(m.domain_id, []).append(m)

    domains = db.query(Domain).order_by(Domain.id.asc()).all()
    res = []
    for d in domains:
        is_ext_dom = bool(getattr(d, "is_external", False))
        dom_mbs = mbs_by_dom.get(d.id, [])
        g = grant_by_dom.get(d.id)
        if is_ext_dom and not dom_mbs:
            continue
        if not adm and not dom_mbs and g is None:
            continue
        mbs = []
        domain_unread = 0
        for m in dom_mbs:
            unread = db.query(Mail).filter(
                Mail.mailbox_id == m.id,
                Mail.is_read == False,
                Mail.is_deleted == False,
                Mail.folder == "inbox"
            ).count()
            domain_unread += unread
            mbs.append({
                "id": m.id,
                "owner_id": m.owner_id,
                "prefix": m.prefix,
                "address": m.address,
                "name": m.name,
                "is_default": m.is_default,
                "group_id": m.group_id,
                "group_name": m.group.name if m.group else "未分组",
                "role": m.role,
                "is_vip": m.is_vip,
                "is_temp": bool(getattr(m, "is_temp", False)),
                "expires_at": format_utc_iso(m.expires_at) if getattr(m, "expires_at", None) else None,
                "is_external": bool(m.is_external),
                "provider": m.provider or "local",
                "imap_host": m.imap_host or "",
                "imap_port": m.imap_port or 993,
                "smtp_host": m.smtp_host or "",
                "smtp_port": m.smtp_port or 465,
                "sync_status": m.sync_status or "ok",
                "sync_history": bool(getattr(m, "sync_history", True)),
                "last_synced_at": format_utc_iso(m.last_synced_at) if m.last_synced_at else None,
                "unread_count": unread,
                "created_at": format_utc_iso(m.created_at)
            })

        entry: Dict[str, Any] = {
            "id": d.id,
            "name": d.name,
            "description": d.description,
            "is_verified": d.is_verified,
            "is_external": is_ext_dom,
            "can_create_temp": bool((not is_ext_dom) and (adm or (cap.get("allow_temp_provision", True) and g is not None))),
            "prefix_mode": g["prefix_mode"] if g else ("namespaced_custom" if adm else None),
            "namespace": g["namespace"] if g else None,
            "mailboxes": mbs,
            "total_mailboxes": len(mbs),
            "unread_count": domain_unread,
            "created_at": format_utc_iso(d.created_at)
        }
        if adm:
            entry["dns_records"] = {
                "mx": d.mx_record,
                "spf": d.spf_record,
                "dkim_selector": d.dkim_selector,
                "dkim_value": d.dkim_public_key,
                "dmarc": d.dmarc_record
            }
        res.append(entry)
    return res

def _cleanup_mail_cache_files(mails: List[Mail], mailbox_ids: Optional[List[int]] = None) -> None:
    cache_root = os.path.normcase(os.path.realpath(ATTACHMENT_CACHE_DIR))
    for m in mails or []:
        candidates = [os.path.join(ATTACHMENT_CACHE_DIR, f"mail_{m.id}.eml")]
        if m.maildir_path and not str(m.maildir_path).startswith("imap://"):
            resolved = os.path.realpath(m.maildir_path)
            if os.path.commonpath([cache_root, os.path.normcase(resolved)]) == cache_root:
                candidates.append(resolved)
        for p in candidates:
            try:
                if os.path.isfile(p):
                    os.remove(p)
            except Exception:
                pass
    for mb_id in mailbox_ids or []:
        prefix = f"imap_{mb_id}_"
        try:
            for fname in os.listdir(ATTACHMENT_CACHE_DIR):
                if fname.startswith(prefix) and fname.endswith(".eml"):
                    fpath = os.path.join(ATTACHMENT_CACHE_DIR, fname)
                    if os.path.isfile(fpath):
                        os.remove(fpath)
        except Exception:
            pass


@app.post("/api/domains")
def create_domain(payload: DomainCreate, request: Request, db: Session = Depends(get_db)):
    user = require_admin_user(request, db, session_only=True)
    name = validate_domain_name(payload.name)

    if db.query(Domain).filter(Domain.name == name).first():
        raise HTTPException(status_code=400, detail="该域名已绑定")

    domain = Domain(
        user_id=user.id,
        name=name,
        description=payload.description or "自定个人域名",
        is_verified=True,
        mx_record=f"mail.{name}",
        spf_record="v=spf1 mx ~all"
    )
    db.add(domain)
    db.flush()

    # Automatically create default admin mailbox
    default_mb = Mailbox(
        domain_id=domain.id,
        owner_id=user.id,
        prefix="admin",
        address=f"admin@{name}",
        name="主邮箱",
        role="admin",
        is_default=True,
        is_vip=False
    )
    db.add(default_mb)
    db.flush()

    # Provision in Maildir + Postfix + Dovecot before committing DB state
    try:
        provision_system_mailbox(name, "admin", strict=True)
    except SystemProvisioningError as exc:
        db.rollback()
        deprovision_system_domain(name, strict=False)
        raise HTTPException(status_code=500, detail=f"系统域名邮箱开通失败: {exc}")
    db.commit()
    db.refresh(domain)

    return {
        "status": "success",
        "id": domain.id,
        "domain_id": domain.id,
        "name": domain.name,
        "description": domain.description,
        "is_verified": domain.is_verified,
        "is_external": bool(getattr(domain, "is_external", False)),
        "dns_records": {
            "mx": domain.mx_record,
            "spf": domain.spf_record,
            "dkim_selector": domain.dkim_selector,
            "dkim_value": domain.dkim_public_key,
            "dmarc": domain.dmarc_record,
        },
        "created_at": format_utc_iso(domain.created_at),
    }

@app.delete("/api/domains/{domain_id}")
def delete_domain(domain_id: int, request: Request, db: Session = Depends(get_db)):
    require_admin_user(request, db, session_only=True)
    d = db.query(Domain).filter(Domain.id == domain_id).first()
    if not d:
        raise HTTPException(status_code=404, detail="Domain not found")
    mb_list = list(d.mailboxes)
    if not getattr(d, "is_external", False):
        try:
            for mb in mb_list:
                if not mb.is_external:
                    deprovision_system_mailbox(d.name, mb.prefix, strict=True)
            deprovision_system_domain(d.name, strict=True)
        except SystemProvisioningError as exc:
            raise HTTPException(status_code=500, detail=f"系统域名停用失败: {exc}")
    mb_ids = [mb.id for mb in mb_list]
    mails_to_clean = db.query(Mail).filter(Mail.mailbox_id.in_(mb_ids)).all() if mb_ids else []
    _cleanup_mail_cache_files(mails_to_clean, mailbox_ids=mb_ids)
    db.query(UserDomainGrant).filter(UserDomainGrant.domain_id == d.id).delete()
    db.query(MailboxHistory).filter(MailboxHistory.domain_id == d.id).update(
        {MailboxHistory.domain_id: None}, synchronize_session=False
    )
    db.delete(d)
    db.commit()
    return {"status": "deleted"}

class MailboxCreate(BaseModel):
    prefix: str
    name: Optional[str] = ""
    group_id: Optional[int] = None
    role: Optional[str] = "personal"

@app.post("/api/domains/{domain_id}/mailboxes")
def create_mailbox_under_domain(domain_id: int, payload: MailboxCreate, request: Request, db: Session = Depends(get_db)):
    user = require_admin_user(request, db, session_only=True)
    domain = db.query(Domain).filter(Domain.id == domain_id).first()
    if not domain:
        raise HTTPException(status_code=404, detail="Domain not found")
    if getattr(domain, "is_external", False):
        raise HTTPException(status_code=400, detail="外部互联域名不支持直接开通本地邮箱，请通过外部邮箱接入绑定")

    pfx = validate_mailbox_prefix(payload.prefix)
    full_address = f"{pfx}@{domain.name}"

    if db.query(Mailbox).filter(Mailbox.address == full_address).first():
        raise HTTPException(status_code=400, detail="该邮箱前缀在此域名下已存在")

    mb = Mailbox(
        domain_id=domain.id,
        owner_id=user.id,
        group_id=payload.group_id if payload.group_id and payload.group_id > 0 else None,
        role=payload.role or "personal",
        prefix=pfx,
        address=full_address,
        name=payload.name or pfx,
        is_default=False
    )
    db.add(mb)
    db.flush()

    # Ensure default label mapping if none
    lbl_core = (
        db.query(MailboxLabel)
        .filter(owned_user_id_filter(MailboxLabel.user_id, user), MailboxLabel.name.in_(["常用邮箱", "核心日常与管理"]))
        .order_by(MailboxLabel.id.asc())
        .first()
    )
    if lbl_core:
        db.add(MailboxLabelMapping(mailbox_id=mb.id, label_id=lbl_core.id))
        db.flush()

    # Provision in Maildir + Postfix + Dovecot before committing DB row
    try:
        provision_system_mailbox(domain.name, pfx, strict=True)
    except SystemProvisioningError as exc:
        db.rollback()
        deprovision_system_mailbox(domain.name, pfx, strict=False)
        raise HTTPException(status_code=500, detail=f"系统邮箱底层开通失败: {exc}")

    db.commit()
    db.refresh(mb)

    return {
        "id": mb.id,
        "prefix": mb.prefix,
        "address": mb.address,
        "name": mb.name,
        "domain_id": mb.domain_id,
        "role": mb.role
    }

@app.delete("/api/mailboxes/{mailbox_id}")
def delete_mailbox(mailbox_id: int, request: Request, db: Session = Depends(get_db)):
    user = require_current_user(request, db)
    adm = is_user_admin(user)
    if adm:
        mb = db.query(Mailbox).filter(Mailbox.id == mailbox_id).first()
    else:
        mb = db.query(Mailbox).filter(Mailbox.id == mailbox_id, Mailbox.owner_id == user.id).first()
    if not mb:
        raise HTTPException(status_code=404, detail="Mailbox not found")
    if not adm and not mb.is_external and not getattr(mb, "is_temp", False):
        raise HTTPException(status_code=403, detail="持久域名邮箱需联系管理员删除")
    domain = mb.domain
    domain_name = domain.name if domain else "example.com"
    pfx = mb.prefix
    is_ext = bool(mb.is_external)
    if not is_ext:
        try:
            deprovision_system_mailbox(domain_name, pfx, strict=True)
        except SystemProvisioningError as exc:
            raise HTTPException(status_code=500, detail=f"系统邮箱停用或归档失败: {exc}")
        record_mailbox_history(db, mb, end_reason="admin_deleted" if adm else "user_deleted")
    mails_to_clean = db.query(Mail).filter(Mail.mailbox_id == mb.id).all()
    _cleanup_mail_cache_files(mails_to_clean, mailbox_ids=[mb.id])
    db.query(MailboxLabelMapping).filter(MailboxLabelMapping.mailbox_id == mb.id).delete()
    db.delete(mb)
    db.commit()
    if is_ext and domain and getattr(domain, "is_external", False) and len(domain.mailboxes) == 0:
        db.delete(domain)
        db.commit()
    return {"status": "deleted"}

# ----------------- EXTERNAL THIRD-PARTY MAILBOXES API -----------------
class ExternalMailboxPayload(BaseModel):
    address: str
    auth_password: Optional[str] = ""
    name: Optional[str] = ""
    provider: Optional[str] = "auto"
    imap_host: Optional[str] = ""
    imap_port: Optional[int] = 993
    smtp_host: Optional[str] = ""
    smtp_port: Optional[int] = 465
    label_ids: Optional[List[int]] = None
    is_vip: Optional[bool] = False
    sync_history: Optional[bool] = None
    test_smtp: Optional[bool] = True

def _resolve_external_auth_password(
    raw_password: Optional[str],
    existing_mb: Optional[Mailbox],
    cfg: Dict[str, Any],
) -> str:
    pwd = (raw_password or "").strip()
    if pwd:
        return pwd
    if existing_mb and getattr(existing_mb, "is_external", False):
        same_imap = (cfg.get("imap_host") or "").strip().lower() == (existing_mb.imap_host or "").strip().lower()
        same_smtp = (cfg.get("smtp_host") or "").strip().lower() == (existing_mb.smtp_host or "").strip().lower()
        if same_imap and same_smtp:
            saved = (existing_mb.get_auth_password() or "").strip()
            if saved:
                return saved
        raise HTTPException(status_code=400, detail="修改服务器地址后请重新输入邮箱授权码或应用专用密码")
    raise HTTPException(status_code=400, detail="请输入邮箱授权码或应用专用密码")

@app.get("/api/external-providers")
def list_external_providers():
    return list(EXTERNAL_PROVIDERS.values())

@app.post("/api/external-mailboxes/test")
def api_test_external_mailbox(payload: ExternalMailboxPayload, request: Request, db: Session = Depends(get_db)):
    user = require_current_user(request, db)
    if not is_user_admin(user) and not get_admin_cap(user=user).get("can_add_external", True):
        raise HTTPException(status_code=403, detail="管理员未开启您的外部邮箱绑定权限")
    addr = payload.address.strip().lower()
    if "@" not in addr:
        raise HTTPException(status_code=400, detail="请输入完整的邮箱地址（如 example@gmail.com 或 123456@qq.com）")

    cfg = resolve_external_provider_config(
        address=addr,
        provider=payload.provider,
        imap_host=payload.imap_host,
        imap_port=payload.imap_port,
        smtp_host=payload.smtp_host,
        smtp_port=payload.smtp_port
    )
    if not cfg["imap_host"]:
        raise HTTPException(status_code=400, detail="请填写 IMAP 服务器地址")

    existing_mb = db.query(Mailbox).filter(Mailbox.address == addr).first()
    if existing_mb and existing_mb.owner_id is not None and existing_mb.owner_id != user.id:
        raise HTTPException(status_code=409, detail="该外部邮箱地址已被其他账号绑定")
    if existing_mb and existing_mb.owner_id is None and not is_user_admin(user):
        raise HTTPException(status_code=409, detail="该外部邮箱地址已被其他账号绑定")
    effective_pwd = _resolve_external_auth_password(payload.auth_password, existing_mb, cfg)

    res = test_external_mailbox_connection(
        address=addr,
        password=effective_pwd,
        imap_host=cfg["imap_host"],
        imap_port=cfg["imap_port"],
        smtp_host=cfg["smtp_host"],
        smtp_port=cfg["smtp_port"],
        test_smtp=bool(payload.test_smtp)
    )
    return {
        "status": "ok",
        "provider": cfg["provider"],
        "imap_host": cfg["imap_host"],
        "imap_port": cfg["imap_port"],
        "smtp_host": cfg["smtp_host"],
        "smtp_port": cfg["smtp_port"],
        "inbox_total": res["inbox_total"],
        "message": res["message"]
    }

@app.post("/api/external-mailboxes")
def create_or_update_external_mailbox(payload: ExternalMailboxPayload, request: Request, db: Session = Depends(get_db)):
    user = require_current_user(request, db)
    if not is_user_admin(user) and not get_admin_cap(user=user).get("can_add_external", True):
        raise HTTPException(status_code=403, detail="管理员未开启您的外部邮箱绑定权限")
    addr = payload.address.strip().lower()
    if "@" not in addr:
        raise HTTPException(status_code=400, detail="请输入完整的邮箱地址（如 example@gmail.com 或 123456@qq.com）")

    raw_pfx, raw_dom = addr.split("@", 1)
    pfx = validate_mailbox_prefix(raw_pfx)
    dom_name = validate_domain_name(raw_dom)
    addr = f"{pfx}@{dom_name}"
    _check_agent_policy(request, target_address=addr, is_send=True)

    existing_domain = db.query(Domain).filter(Domain.name == dom_name).first()
    if existing_domain and not getattr(existing_domain, "is_external", False):
        raise HTTPException(status_code=400, detail="本地自建域名不支持覆盖接入为外部互联邮箱")
    existing_mb = db.query(Mailbox).filter(Mailbox.address == addr).first()
    if existing_mb and not getattr(existing_mb, "is_external", False):
        raise HTTPException(status_code=400, detail="本地系统邮箱不支持原地覆盖为外部互联邮箱")
    if existing_mb:
        if (existing_mb.owner_id is not None and existing_mb.owner_id != user.id) or (
            existing_mb.owner_id is None and not is_user_admin(user)
        ):
            raise HTTPException(status_code=409, detail="该外部邮箱地址已被其他账号绑定")

    cfg = resolve_external_provider_config(
        address=addr,
        provider=payload.provider,
        imap_host=payload.imap_host,
        imap_port=payload.imap_port,
        smtp_host=payload.smtp_host,
        smtp_port=payload.smtp_port
    )
    if not cfg["imap_host"]:
        raise HTTPException(status_code=400, detail="请填写 IMAP 服务器地址")

    effective_pwd = _resolve_external_auth_password(payload.auth_password, existing_mb, cfg)

    conn_res = test_external_mailbox_connection(
        address=addr,
        password=effective_pwd,
        imap_host=cfg["imap_host"],
        imap_port=cfg["imap_port"],
        smtp_host=cfg["smtp_host"],
        smtp_port=cfg["smtp_port"],
        test_smtp=bool(payload.test_smtp)
    )
    clean_pwd = conn_res["clean_password"]

    primary_admin = get_primary_admin(db)
    domain = db.query(Domain).filter(Domain.name == dom_name).first()
    if domain and not getattr(domain, "is_external", False):
        raise HTTPException(status_code=400, detail="本地自建域名不支持覆盖接入为外部互联邮箱")
    if not domain:
        domain = Domain(
            user_id=primary_admin.id if primary_admin else user.id,
            name=dom_name,
            description=f"外部互联邮箱 (@{dom_name})",
            is_verified=True,
            is_external=True,
            mx_record=cfg["imap_host"],
            spf_record=f"SMTP: {cfg['smtp_host']}:{cfg['smtp_port']}"
        )
        db.add(domain)
        db.commit()
        db.refresh(domain)

    mb = db.query(Mailbox).filter(Mailbox.address == addr, owned_mailbox_filter(user)).first()
    if mb:
        if mb.owner_id is None:
            mb.owner_id = user.id
        if not getattr(mb, "is_external", False):
            raise HTTPException(status_code=400, detail="本地系统邮箱不支持原地覆盖为外部互联邮箱")
        prev_sync_history = bool(getattr(mb, "sync_history", True))
        mb.name = (payload.name or "").strip() or mb.name or pfx
        mb.is_external = True
        mb.provider = cfg["provider"]
        mb.imap_host = cfg["imap_host"]
        mb.imap_port = cfg["imap_port"]
        mb.smtp_host = cfg["smtp_host"]
        mb.smtp_port = cfg["smtp_port"]
        mb.set_auth_password(clean_pwd)
        mb.sync_status = "ok"
        if payload.is_vip is not None:
            mb.is_vip = payload.is_vip
        if payload.sync_history is not None:
            new_sync_history = bool(payload.sync_history)
            mb.sync_history = new_sync_history
            if new_sync_history and not prev_sync_history:
                mb.imap_min_uid = -1
                mb.imap_backfill_cursor = 0
            elif (not new_sync_history) and prev_sync_history:
                mb.imap_min_uid = -1
        db.commit()
        is_new_ext_mb = False
    else:
        is_new_ext_mb = True
        initial_sync_history = bool(payload.sync_history) if payload.sync_history is not None else False
        grp_core = (
            db.query(MailboxGroup)
            .filter(owned_user_id_filter(MailboxGroup.user_id, user), MailboxGroup.name.in_(["常用邮箱", "核心日常与管理"]))
            .order_by(MailboxGroup.id.asc())
            .first()
        )
        mb = Mailbox(
            domain_id=domain.id,
            owner_id=user.id,
            group_id=grp_core.id if grp_core else None,
            role="personal",
            prefix=pfx,
            address=addr,
            name=(payload.name or "").strip() or f"{cfg['provider'].upper()} ({pfx})",
            is_default=False,
            is_vip=bool(payload.is_vip),
            is_external=True,
            provider=cfg["provider"],
            imap_host=cfg["imap_host"],
            imap_port=cfg["imap_port"],
            smtp_host=cfg["smtp_host"],
            smtp_port=cfg["smtp_port"],
            sync_status="ok",
            sync_history=initial_sync_history,
            imap_min_uid=-1,
        )
        mb.set_auth_password(clean_pwd)
        db.add(mb)
        db.commit()
        db.refresh(mb)

    # Set business labels (scoped to current user)
    if payload.label_ids is not None:
        db.query(MailboxLabelMapping).filter(MailboxLabelMapping.mailbox_id == mb.id).delete()
        for lid in payload.label_ids:
            if db.query(MailboxLabel).filter(MailboxLabel.id == lid, owned_user_id_filter(MailboxLabel.user_id, user)).first():
                db.add(MailboxLabelMapping(mailbox_id=mb.id, label_id=lid))
        db.commit()
    elif is_new_ext_mb and len(mb.labels) == 0:
        lbl_core = (
            db.query(MailboxLabel)
            .filter(owned_user_id_filter(MailboxLabel.user_id, user), MailboxLabel.name.in_(["常用邮箱", "核心日常与管理"]))
            .order_by(MailboxLabel.id.asc())
            .first()
        )
        if lbl_core:
            db.add(MailboxLabelMapping(mailbox_id=mb.id, label_id=lbl_core.id))
            db.commit()

    # Run initial sync immediately (if sync_history=False, this locks baseline UID without pulling old mail)
    # 凭据刚接入/更新，绕过退避立即验证。
    synced_count = sync_single_external_mailbox(db, mb, max_fetch=40, force=True)
    action_word = "成功接入" if is_new_ext_mb else "已更新"
    if not bool(getattr(mb, "sync_history", True)):
        if synced_count > 0:
            msg = f"{action_word} {mb.address}（仅同步后续新邮件，本次拉取 {synced_count} 封新邮件）"
        else:
            msg = f"{action_word} {mb.address}，已设为仅同步后续新邮件"
    else:
        msg = f"{action_word} {mb.address}，已同步 {synced_count} 封邮件"

    return {
        "status": "success",
        "id": mb.id,
        "address": mb.address,
        "name": mb.name,
        "provider": mb.provider,
        "sync_history": bool(getattr(mb, "sync_history", True)),
        "synced_new_mails": synced_count,
        "message": msg
    }

@app.post("/api/external-mailboxes/{mailbox_id}/sync")
def manual_sync_external_mailbox(mailbox_id: int, request: Request, db: Session = Depends(get_db)):
    user = require_current_user(request, db)
    mb = db.query(Mailbox).filter(Mailbox.id == mailbox_id, owned_mailbox_filter(user)).first()
    if not mb or not mb.is_external:
        raise HTTPException(status_code=404, detail="未找到该外部邮箱")
    _check_agent_policy(request, target_address=mb.address, is_sync=True)
    # 手动同步绕过退避一次。
    new_count = sync_single_external_mailbox(db, mb, max_fetch=50, force=True)
    sync_st = str(mb.sync_status or "ok")
    if sync_st.startswith(("error", "auth_error", "backoff")):
        status_val = "error"
    elif sync_st.startswith("partial_error"):
        status_val = "partial_error"
    else:
        status_val = "ok"
    resp: Dict[str, Any] = {
        "status": status_val,
        "mailbox_id": mb.id,
        "address": mb.address,
        "new_mails": new_count,
        "sync_status": sync_st,
        "last_synced_at": format_utc_iso(mb.last_synced_at) if mb.last_synced_at else None,
    }
    if status_val != "ok":
        resp["detail"] = sync_st
    return resp

# ----------------- BUSINESS LABELS & GROUPS CRUD -----------------
class LabelCreate(BaseModel):
    name: str
    description: Optional[str] = ""
    icon: Optional[str] = "Tag"
    color: Optional[str] = "#6366f1"
    sort_order: Optional[int] = 0

class LabelUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    icon: Optional[str] = None
    color: Optional[str] = None
    sort_order: Optional[int] = None

class GroupCreate(BaseModel):
    name: str
    description: Optional[str] = ""
    icon: Optional[str] = "Folder"
    color: Optional[str] = "#6366f1"
    sort_order: Optional[int] = 0

class GroupUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    icon: Optional[str] = None
    color: Optional[str] = None
    sort_order: Optional[int] = None

class MailboxMetadataUpdate(BaseModel):
    group_id: Optional[int] = None
    label_ids: Optional[List[int]] = None
    role: Optional[str] = None
    name: Optional[str] = None
    is_vip: Optional[bool] = None

class UserSettingsUpdate(BaseModel):
    sidebar_grouping_mode: Optional[str] = None
    settings: Optional[dict] = None

@app.get("/api/mailbox-labels")
def list_mailbox_labels(request: Request, db: Session = Depends(get_db)):
    user = require_current_user(request, db)
    _sync_user_maildir(db, user)
    accessible_ids = set(get_user_accessible_mailbox_ids(db, user))
    labels = (
        db.query(MailboxLabel)
        .filter(owned_user_id_filter(MailboxLabel.user_id, user))
        .order_by(MailboxLabel.sort_order.asc(), MailboxLabel.id.asc())
        .all()
    )
    res = []
    for l in labels:
        mbs = [m for m in l.mailboxes if m.id in accessible_ids]
        unread = sum(
            db.query(Mail).filter(
                Mail.mailbox_id == m.id,
                Mail.is_read == False,
                Mail.is_deleted == False,
                Mail.folder == "inbox"
            ).count()
            for m in mbs
        )
        res.append({
            "id": l.id,
            "name": l.name,
            "description": l.description,
            "icon": l.icon,
            "color": l.color,
            "sort_order": l.sort_order,
            "total_mailboxes": len(mbs),
            "unread_count": unread,
            "created_at": format_utc_iso(l.created_at)
        })
    return res

@app.post("/api/mailbox-labels")
def create_mailbox_label(payload: LabelCreate, request: Request, db: Session = Depends(get_db)):
    user = require_current_user(request, db)
    if payload.sort_order and payload.sort_order > 0:
        next_sort = payload.sort_order
    else:
        existing_orders = [
            x[0] or 0
            for x in db.query(MailboxLabel.sort_order).filter(owned_user_id_filter(MailboxLabel.user_id, user)).all()
        ]
        next_sort = (max(existing_orders) + 1) if existing_orders else 1
    l = MailboxLabel(
        user_id=user.id,
        name=payload.name.strip(),
        description=payload.description or "",
        icon=payload.icon or "Tag",
        color=payload.color or "#6366f1",
        sort_order=next_sort
    )
    db.add(l)
    db.commit()
    db.refresh(l)
    return {"status": "success", "id": l.id, "name": l.name, "sort_order": l.sort_order}

class LabelReorderPayload(BaseModel):
    label_ids: List[int]

@app.post("/api/mailbox-labels/reorder")
@app.put("/api/mailbox-labels/reorder")
def reorder_mailbox_labels(payload: LabelReorderPayload, request: Request, db: Session = Depends(get_db)):
    user = require_current_user(request, db)
    for idx, lid in enumerate(payload.label_ids):
        if lid and lid > 0:
            lbl = db.query(MailboxLabel).filter(
                MailboxLabel.id == lid, owned_user_id_filter(MailboxLabel.user_id, user)
            ).first()
            if lbl:
                lbl.sort_order = idx + 1
    db.commit()
    return {"status": "success", "label_ids": payload.label_ids}


class MailboxReorderPayload(BaseModel):
    mailbox_ids: List[int]
    label_id: Optional[int] = None
    domain_id: Optional[int] = None


@app.post("/api/mailboxes/reorder")
@app.put("/api/mailboxes/reorder")
def reorder_mailboxes(payload: MailboxReorderPayload, request: Request, db: Session = Depends(get_db)):
    user = require_current_user(request, db)
    accessible_ids = set(get_user_accessible_mailbox_ids(db, user))
    ordered_ids: List[int] = []
    seen = set()
    for mid in payload.mailbox_ids:
        if mid and mid > 0 and mid in accessible_ids and mid not in seen:
            ordered_ids.append(mid)
            seen.add(mid)

    if payload.label_id is not None and payload.label_id > 0:
        lbl = db.query(MailboxLabel).filter(
            MailboxLabel.id == payload.label_id, owned_user_id_filter(MailboxLabel.user_id, user)
        ).first()
        if not lbl:
            raise HTTPException(status_code=404, detail="Label not found")
        mappings = (
            db.query(MailboxLabelMapping)
            .filter(MailboxLabelMapping.label_id == lbl.id)
            .order_by(MailboxLabelMapping.sort_order.asc(), MailboxLabelMapping.id.asc())
            .all()
        )
        map_by_mb = {m.mailbox_id: m for m in mappings if m.mailbox_id in accessible_ids}
        rank = 1
        for mid in ordered_ids:
            row = map_by_mb.pop(mid, None)
            if row is not None:
                row.sort_order = rank
                rank += 1
        for row in mappings:
            if row.mailbox_id in map_by_mb:
                row.sort_order = rank
                rank += 1
    else:
        q = db.query(Mailbox).filter(owned_mailbox_filter(user))
        if payload.domain_id is not None and payload.domain_id > 0:
            q = q.filter(Mailbox.domain_id == payload.domain_id)
        elif payload.label_id == 0:
            user_lbl_ids = db.query(MailboxLabel.id).filter(owned_user_id_filter(MailboxLabel.user_id, user))
            assigned_subq = db.query(MailboxLabelMapping.mailbox_id).filter(
                MailboxLabelMapping.label_id.in_(user_lbl_ids)
            ).distinct()
            q = q.filter(Mailbox.id.notin_(assigned_subq))
        scope_mbs = q.order_by(Mailbox.sort_order.asc(), Mailbox.id.asc()).all()
        mb_by_id = {m.id: m for m in scope_mbs}
        rank = 1
        for mid in ordered_ids:
            mb_obj = mb_by_id.pop(mid, None)
            if mb_obj is not None:
                mb_obj.sort_order = rank
                rank += 1
            else:
                direct_mb = db.query(Mailbox).filter(Mailbox.id == mid, owned_mailbox_filter(user)).first()
                if direct_mb is not None:
                    direct_mb.sort_order = rank
                    rank += 1
        for mb_obj in scope_mbs:
            if mb_obj.id in mb_by_id:
                mb_obj.sort_order = rank
                rank += 1

    db.commit()
    return {"status": "success", "mailbox_ids": ordered_ids}

@app.patch("/api/mailbox-labels/{label_id}")
def update_mailbox_label(label_id: int, payload: LabelUpdate, request: Request, db: Session = Depends(get_db)):
    user = require_current_user(request, db)
    l = db.query(MailboxLabel).filter(
        MailboxLabel.id == label_id, owned_user_id_filter(MailboxLabel.user_id, user)
    ).first()
    if not l:
        raise HTTPException(status_code=404, detail="Label not found")
    if payload.name is not None: l.name = payload.name.strip()
    if payload.description is not None: l.description = payload.description
    if payload.icon is not None: l.icon = payload.icon
    if payload.color is not None: l.color = payload.color
    if payload.sort_order is not None: l.sort_order = payload.sort_order
    db.commit()
    return {"status": "success"}

@app.delete("/api/mailbox-labels/{label_id}")
def delete_mailbox_label(label_id: int, request: Request, db: Session = Depends(get_db)):
    user = require_current_user(request, db)
    l = db.query(MailboxLabel).filter(
        MailboxLabel.id == label_id, owned_user_id_filter(MailboxLabel.user_id, user)
    ).first()
    if not l:
        raise HTTPException(status_code=404, detail="Label not found")
    u_settings = dict(user.settings or {})
    if not u_settings.get("default_labels_initialized"):
        u_settings["default_labels_initialized"] = True
        user.settings = u_settings
    db.query(MailboxLabelMapping).filter(MailboxLabelMapping.label_id == label_id).delete()
    db.delete(l)
    db.commit()
    return {"status": "deleted", "id": label_id}

@app.get("/api/groups")
def list_groups(request: Request, db: Session = Depends(get_db)):
    user = require_current_user(request, db)
    _sync_user_maildir(db, user)
    accessible_ids = set(get_user_accessible_mailbox_ids(db, user))
    groups = (
        db.query(MailboxGroup)
        .filter(owned_user_id_filter(MailboxGroup.user_id, user))
        .order_by(MailboxGroup.sort_order.asc(), MailboxGroup.id.asc())
        .all()
    )
    res = []
    for g in groups:
        mbs = [m for m in g.mailboxes if m.id in accessible_ids]
        unread = sum(
            db.query(Mail).filter(
                Mail.mailbox_id == m.id,
                Mail.is_read == False,
                Mail.is_deleted == False,
                Mail.folder == "inbox"
            ).count()
            for m in mbs
        )
        res.append({
            "id": g.id,
            "name": g.name,
            "description": g.description,
            "icon": g.icon,
            "color": g.color,
            "sort_order": g.sort_order,
            "total_mailboxes": len(mbs),
            "unread_count": unread,
            "created_at": format_utc_iso(g.created_at)
        })
    return res

@app.post("/api/groups")
def create_group(payload: GroupCreate, request: Request, db: Session = Depends(get_db)):
    user = require_current_user(request, db)
    g = MailboxGroup(
        user_id=user.id,
        name=payload.name.strip(),
        description=payload.description or "",
        icon=payload.icon or "Folder",
        color=payload.color or "#6366f1",
        sort_order=payload.sort_order or 0
    )
    db.add(g)
    db.commit()
    db.refresh(g)
    return {"status": "success", "id": g.id, "name": g.name}

@app.patch("/api/groups/{group_id}")
def update_group(group_id: int, payload: GroupUpdate, request: Request, db: Session = Depends(get_db)):
    user = require_current_user(request, db)
    g = db.query(MailboxGroup).filter(
        MailboxGroup.id == group_id, owned_user_id_filter(MailboxGroup.user_id, user)
    ).first()
    if not g:
        raise HTTPException(status_code=404, detail="Group not found")
    if payload.name is not None: g.name = payload.name.strip()
    if payload.description is not None: g.description = payload.description
    if payload.icon is not None: g.icon = payload.icon
    if payload.color is not None: g.color = payload.color
    if payload.sort_order is not None: g.sort_order = payload.sort_order
    db.commit()
    return {"status": "success"}

@app.delete("/api/groups/{group_id}")
def delete_group(group_id: int, request: Request, db: Session = Depends(get_db)):
    user = require_current_user(request, db)
    g = db.query(MailboxGroup).filter(
        MailboxGroup.id == group_id, owned_user_id_filter(MailboxGroup.user_id, user)
    ).first()
    if not g:
        raise HTTPException(status_code=404, detail="Group not found")
    u_settings = dict(user.settings or {})
    if not u_settings.get("default_labels_initialized"):
        u_settings["default_labels_initialized"] = True
        user.settings = u_settings
    for mb in g.mailboxes:
        mb.group_id = None
    db.delete(g)
    db.commit()
    return {"status": "deleted", "id": group_id}

@app.patch("/api/mailboxes/{mailbox_id}/metadata")
def update_mailbox_metadata(mailbox_id: int, payload: MailboxMetadataUpdate, request: Request, db: Session = Depends(get_db)):
    user = require_current_user(request, db)
    mb = db.query(Mailbox).filter(Mailbox.id == mailbox_id, owned_mailbox_filter(user)).first()
    if not mb:
        raise HTTPException(status_code=404, detail="Mailbox not found")

    if payload.label_ids is not None:
        existing_rows = (
            db.query(MailboxLabelMapping)
            .filter(MailboxLabelMapping.mailbox_id == mb.id)
            .all()
        )
        preserved_orders = {r.label_id: (r.sort_order or 0) for r in existing_rows}
        db.query(MailboxLabelMapping).filter(MailboxLabelMapping.mailbox_id == mb.id).delete()
        seen_lids = set()
        for lid in payload.label_ids:
            if lid in seen_lids:
                continue
            seen_lids.add(lid)
            lbl = db.query(MailboxLabel).filter(
                MailboxLabel.id == lid, owned_user_id_filter(MailboxLabel.user_id, user)
            ).first()
            if lbl:
                if lid in preserved_orders and preserved_orders[lid] > 0:
                    target_sort = preserved_orders[lid]
                else:
                    last_row = (
                        db.query(MailboxLabelMapping)
                        .filter(MailboxLabelMapping.label_id == lid)
                        .order_by(MailboxLabelMapping.sort_order.desc(), MailboxLabelMapping.id.desc())
                        .first()
                    )
                    target_sort = ((last_row.sort_order or 0) + 1) if last_row else 1
                db.add(MailboxLabelMapping(mailbox_id=mb.id, label_id=lid, sort_order=target_sort))
        db.commit()

    if payload.group_id is not None:
        if payload.group_id > 0:
            grp = db.query(MailboxGroup).filter(
                MailboxGroup.id == payload.group_id, owned_user_id_filter(MailboxGroup.user_id, user)
            ).first()
            if not grp:
                raise HTTPException(status_code=404, detail="Group not found")
            mb.group_id = grp.id
        else:
            mb.group_id = None
    if payload.role is not None:
        mb.role = payload.role
    if payload.name is not None:
        mb.name = payload.name.strip()
    if payload.is_vip is not None:
        mb.is_vip = payload.is_vip
    db.commit()
    return {"status": "success"}

# ----------------- USER PREFERENCES & SETTINGS -----------------
@app.get("/api/user/settings")
def get_user_settings(request: Request, db: Session = Depends(get_db)):
    user = require_current_user(request, db)
    eff_settings = dict(user.settings or {})
    eff_settings["agent_policy"] = normalize_agent_policy(eff_settings.get("agent_policy"))
    adm_cap = get_admin_cap(user=user)
    eff_pol = compute_effective_agent_policy(user)
    return {
        "sidebar_grouping_mode": user.sidebar_grouping_mode or "tags",
        "supported_modes": [
            {"id": "tags", "name": "业务多标签矩阵", "desc": "一个邮箱可挂载多个标签，支持跨组归类与组内拖拽排序"},
            {"id": "domain_first", "name": "域名资产主干", "desc": "以主干域名为边界，管理资产归属与DNS配置"}
        ],
        "settings": eff_settings,
        "agent_policy": eff_settings["agent_policy"],
        "effective_agent_policy": eff_pol,
        "admin_cap": adm_cap,
    }

@app.patch("/api/user/settings")
def update_user_settings(payload: UserSettingsUpdate, request: Request, db: Session = Depends(get_db)):
    user = require_current_user(request, db)
    if payload.sidebar_grouping_mode:
        user.sidebar_grouping_mode = payload.sidebar_grouping_mode
    if payload.settings:
        current = dict(user.settings or {})
        incoming = dict(payload.settings)
        # Never allow users to self-modify admin-enforced ceilings or internal bootstrap flags
        incoming.pop("admin_cap", None)
        incoming.pop("default_labels_initialized", None)
        if "agent_policy" in incoming:
            base_pol = normalize_agent_policy(current.get("agent_policy"))
            raw_pol = incoming["agent_policy"]
            if isinstance(raw_pol, dict):
                merged_pol = {**base_pol, **raw_pol}
                incoming["agent_policy"] = normalize_agent_policy(merged_pol)
            else:
                incoming["agent_policy"] = base_pol
        current.update(incoming)
        user.settings = current
    db.commit()
    norm_pol = normalize_agent_policy((user.settings or {}).get("agent_policy"))
    return {
        "status": "success",
        "sidebar_grouping_mode": user.sidebar_grouping_mode,
        "agent_policy": norm_pol,
        "effective_agent_policy": compute_effective_agent_policy(user),
    }

# ----------------- MULTI-STRATEGY GROUPING PROJECTION -----------------
ROLE_CONFIG = {
    "admin": {"name": "管理", "color": "#6366f1", "icon": "Shield"},
    "billing": {"name": "账单", "color": "#10b981", "icon": "CreditCard"},
    "alert": {"name": "通知", "color": "#f59e0b", "icon": "Activity"},
    "bot": {"name": "自动化", "color": "#a855f7", "icon": "Bot"},
    "support": {"name": "客服", "color": "#38bdf8", "icon": "LifeBuoy"},
    "personal": {"name": "日常", "color": "#94a3b8", "icon": "User"},
    "disposable": {"name": "临时别名", "color": "#64748b", "icon": "Archive"}
}

@app.get("/api/mailboxes/grouped")
def get_grouped_mailboxes(
    request: Request,
    mode: Optional[str] = Query(None, description="tags | domain_first | direct_group | role | status | flat"),
    db: Session = Depends(get_db)
):
    user = require_current_user(request, db)
    adm = is_user_admin(user)
    _sync_user_maildir(db, user)
    selected_mode = mode or user.sidebar_grouping_mode or "tags"

    mailboxes = (
        db.query(Mailbox)
        .filter(owned_mailbox_filter(user))
        .order_by(Mailbox.sort_order.asc(), Mailbox.id.asc())
        .all()
    )
    mb_by_id = {m.id: m for m in mailboxes}
    accessible_ids = set(mb_by_id.keys())
    user_label_ids = {
        r[0]
        for r in db.query(MailboxLabel.id).filter(owned_user_id_filter(MailboxLabel.user_id, user)).all()
    }

    unread_map = {}
    for mb in mailboxes:
        c = db.query(Mail).filter(
            Mail.mailbox_id == mb.id,
            Mail.is_read == False,
            Mail.is_deleted == False,
            Mail.folder == "inbox"
        ).count()
        unread_map[mb.id] = c

    def serialize_mb(mb: Mailbox):
        lbls = [
            {"id": l.id, "name": l.name, "color": l.color, "icon": l.icon}
            for l in mb.labels
            if l.id in user_label_ids
        ]
        return {
            "id": mb.id,
            "owner_id": mb.owner_id,
            "prefix": mb.prefix,
            "address": mb.address,
            "name": mb.name,
            "domain_id": mb.domain_id,
            "domain_name": mb.domain.name if mb.domain else "",
            "group_id": mb.group_id,
            "group_name": mb.group.name if mb.group else "未分组",
            "labels": lbls,
            "label_ids": [l["id"] for l in lbls],
            "role": mb.role,
            "is_default": mb.is_default,
            "is_vip": mb.is_vip,
            "is_temp": bool(getattr(mb, "is_temp", False)),
            "expires_at": format_utc_iso(mb.expires_at) if getattr(mb, "expires_at", None) else None,
            "sort_order": mb.sort_order or 0,
            "is_external": bool(mb.is_external),
            "provider": mb.provider or "local",
            "imap_host": mb.imap_host or "",
            "imap_port": mb.imap_port or 993,
            "smtp_host": mb.smtp_host or "",
            "smtp_port": mb.smtp_port or 465,
            "sync_status": mb.sync_status or "ok",
            "sync_history": bool(getattr(mb, "sync_history", True)),
            "last_synced_at": format_utc_iso(mb.last_synced_at) if mb.last_synced_at else None,
            "unread_count": unread_map.get(mb.id, 0),
            "created_at": format_utc_iso(mb.created_at)
        }

    if selected_mode == "tags":
        unread_mbs = [serialize_mb(m) for m in mailboxes if unread_map.get(m.id, 0) > 0]

        smart_filters = [
            {
                "key": "unread",
                "name": "未读邮箱",
                "color": "#ef4444",
                "icon": "BellRing",
                "total_mailboxes": len(unread_mbs),
                "unread_count": sum(m["unread_count"] for m in unread_mbs),
                "mailboxes": unread_mbs
            }
        ]

        labels = (
            db.query(MailboxLabel)
            .filter(owned_user_id_filter(MailboxLabel.user_id, user))
            .order_by(MailboxLabel.sort_order.asc(), MailboxLabel.id.asc())
            .all()
        )
        all_mappings = (
            db.query(MailboxLabelMapping)
            .filter(MailboxLabelMapping.label_id.in_(user_label_ids))
            .order_by(MailboxLabelMapping.sort_order.asc(), MailboxLabelMapping.id.asc())
            .all()
            if user_label_ids else []
        )
        mbs_by_label: Dict[int, List[Mailbox]] = {}
        for mp in all_mappings:
            mb_obj = mb_by_id.get(mp.mailbox_id)
            if mb_obj is not None:
                mbs_by_label.setdefault(mp.label_id, []).append(mb_obj)

        result_groups = []
        tagged_mb_ids = set()

        for lbl in labels:
            ordered_lbl_mbs = mbs_by_label.get(lbl.id, [])
            lbl_mbs = [serialize_mb(m) for m in ordered_lbl_mbs]
            tagged_mb_ids.update(m.id for m in ordered_lbl_mbs)
            lbl_unread = sum(m["unread_count"] for m in lbl_mbs)
            result_groups.append({
                "group_id": lbl.id,
                "label_id": lbl.id,
                "name": lbl.name,
                "description": lbl.description,
                "group_type": "label",
                "color": lbl.color,
                "icon": lbl.icon,
                "total_mailboxes": len(lbl_mbs),
                "unread_count": lbl_unread,
                "mailboxes": lbl_mbs
            })

        unassigned = [serialize_mb(m) for m in mailboxes if m.id not in tagged_mb_ids]
        if unassigned:
            result_groups.append({
                "group_id": 0,
                "label_id": 0,
                "name": "未分组",
                "description": "尚未分配分组的邮箱",
                "group_type": "label",
                "color": "#64748b",
                "icon": "Inbox",
                "total_mailboxes": len(unassigned),
                "unread_count": sum(m["unread_count"] for m in unassigned),
                "mailboxes": unassigned
            })

        return {
            "mode": "tags",
            "mode_name": "业务多标签矩阵",
            "smart_filters": smart_filters,
            "groups": result_groups
        }

    elif selected_mode == "domain_first":
        grants = get_user_temp_grants(db, user)
        grant_dom_ids = {g["domain_id"] for g in grants}
        cap = get_admin_cap(user=user)
        mbs_by_dom: Dict[int, List[Mailbox]] = {}
        for m in mailboxes:
            mbs_by_dom.setdefault(m.domain_id, []).append(m)
        domains = db.query(Domain).order_by(Domain.id.asc()).all()
        result_groups = []
        for d in domains:
            is_ext_dom = bool(getattr(d, "is_external", False))
            sorted_d_mbs = mbs_by_dom.get(d.id, [])
            if is_ext_dom and not sorted_d_mbs:
                continue
            if not adm and not sorted_d_mbs and d.id not in grant_dom_ids:
                continue
            d_mbs = [serialize_mb(m) for m in sorted_d_mbs]
            d_unread = sum(m["unread_count"] for m in d_mbs)
            result_groups.append({
                "group_id": f"domain_{d.id}",
                "domain_id": d.id,
                "name": f"@{d.name}",
                "description": d.description or f"{d.name} 专属邮箱矩阵",
                "group_type": "domain",
                "color": "#6366f1",
                "icon": "Globe",
                "is_verified": d.is_verified,
                "is_external": is_ext_dom,
                "can_create_temp": bool((not is_ext_dom) and (adm or (cap.get("allow_temp_provision", True) and d.id in grant_dom_ids))),
                "total_mailboxes": len(d_mbs),
                "unread_count": d_unread,
                "mailboxes": d_mbs
            })
        return {"mode": selected_mode, "mode_name": "域名资产分组", "groups": result_groups}

    elif selected_mode == "direct_group":
        groups = (
            db.query(MailboxGroup)
            .filter(owned_user_id_filter(MailboxGroup.user_id, user))
            .order_by(MailboxGroup.sort_order.asc(), MailboxGroup.id.asc())
            .all()
        )
        result_groups = []
        assigned_mb_ids = set()
        for g in groups:
            sorted_g_mbs = sorted([m for m in g.mailboxes if m.id in accessible_ids], key=lambda item: (item.sort_order or 0, item.id))
            group_mbs = [serialize_mb(m) for m in sorted_g_mbs]
            assigned_mb_ids.update(m.id for m in sorted_g_mbs)
            group_unread = sum(m["unread_count"] for m in group_mbs)
            result_groups.append({
                "group_id": f"group_{g.id}",
                "name": g.name,
                "description": g.description,
                "group_type": "custom_group",
                "color": g.color,
                "icon": g.icon,
                "total_mailboxes": len(group_mbs),
                "unread_count": group_unread,
                "mailboxes": group_mbs
            })
        unassigned = [serialize_mb(m) for m in mailboxes if m.id not in assigned_mb_ids]
        if unassigned:
            result_groups.append({
                "group_id": "group_unassigned",
                "name": "未分组邮箱",
                "description": "尚未分配至业务组的邮箱",
                "group_type": "custom_group",
                "color": "#64748b",
                "icon": "Inbox",
                "total_mailboxes": len(unassigned),
                "unread_count": sum(m["unread_count"] for m in unassigned),
                "mailboxes": unassigned
            })
        return {"mode": selected_mode, "mode_name": "自由业务分组", "groups": result_groups}

    elif selected_mode == "role":
        role_buckets = {}
        for r_key, r_cfg in ROLE_CONFIG.items():
            role_buckets[r_key] = {
                "group_id": f"role_{r_key}",
                "name": r_cfg["name"],
                "group_type": "role",
                "color": r_cfg["color"],
                "icon": r_cfg["icon"],
                "mailboxes": []
            }
        for m in mailboxes:
            smb = serialize_mb(m)
            r = m.role if m.role in role_buckets else "personal"
            role_buckets[r]["mailboxes"].append(smb)
        result_groups = []
        for r_key, bucket in role_buckets.items():
            if bucket["mailboxes"]:
                bucket["total_mailboxes"] = len(bucket["mailboxes"])
                bucket["unread_count"] = sum(m["unread_count"] for m in bucket["mailboxes"])
                result_groups.append(bucket)
        return {"mode": selected_mode, "mode_name": "智能职能角色分组", "groups": result_groups}

    elif selected_mode == "status":
        status_buckets = {
            "error": {
                "group_id": "status_error",
                "name": "同步异常",
                "description": "外部连接或同步状态异常的邮箱",
                "group_type": "status",
                "color": "#ef4444",
                "icon": "AlertTriangle",
                "mailboxes": [],
            },
            "unread": {
                "group_id": "status_unread",
                "name": "有新未读",
                "description": "当前存在未读收件的活跃邮箱",
                "group_type": "status",
                "color": "#f59e0b",
                "icon": "BellRing",
                "mailboxes": [],
            },
            "normal": {
                "group_id": "status_normal",
                "name": "运行正常",
                "description": "已同步且收件箱无未读积压的邮箱",
                "group_type": "status",
                "color": "#10b981",
                "icon": "CheckCircle2",
                "mailboxes": [],
            },
        }
        for m in mailboxes:
            smb = serialize_mb(m)
            if str(m.sync_status or "").startswith("error"):
                status_buckets["error"]["mailboxes"].append(smb)
            elif unread_map.get(m.id, 0) > 0:
                status_buckets["unread"]["mailboxes"].append(smb)
            else:
                status_buckets["normal"]["mailboxes"].append(smb)
        result_groups = []
        for bucket in status_buckets.values():
            if bucket["mailboxes"]:
                bucket["total_mailboxes"] = len(bucket["mailboxes"])
                bucket["unread_count"] = sum(m["unread_count"] for m in bucket["mailboxes"])
                result_groups.append(bucket)
        return {"mode": "status", "mode_name": "运行与未读状态分组", "groups": result_groups}

    else:
        flat_list = [serialize_mb(m) for m in mailboxes]
        return {
            "mode": "flat",
            "mode_name": "全平铺极简列表",
            "groups": [
                {
                    "group_id": "flat_all",
                    "name": "全部邮箱平铺",
                    "group_type": "flat",
                    "color": "#6366f1",
                    "icon": "List",
                    "total_mailboxes": len(flat_list),
                    "unread_count": sum(m["unread_count"] for m in flat_list),
                    "mailboxes": flat_list
                }
            ]
        }

# ----------------- FOLDERS & TAGS -----------------
def _escape_like(val: str) -> str:
    return (val or "").replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


@app.get("/api/folders")
def list_folders(request: Request, db: Session = Depends(get_db)):
    user = require_current_user(request, db)
    mb_ids = get_user_accessible_mailbox_ids(db, user)
    if not mb_ids:
        return [
            {"id": "inbox", "name": "收件箱", "icon": "Inbox", "count": 0},
            {"id": "starred", "name": "星标邮件", "icon": "Star", "count": 0},
            {"id": "sent", "name": "已发送", "icon": "Send", "count": 0},
            {"id": "drafts", "name": "草稿箱", "icon": "FileText", "count": 0},
            {"id": "trash", "name": "已删除", "icon": "Trash2", "count": 0},
        ]
    base_q = db.query(Mail).filter(Mail.is_deleted == False, Mail.mailbox_id.in_(mb_ids))
    return [
        {"id": "inbox", "name": "收件箱", "icon": "Inbox", "count": base_q.filter(Mail.folder == "inbox").count()},
        {"id": "starred", "name": "星标邮件", "icon": "Star", "count": base_q.filter(Mail.is_starred == True, Mail.folder != "trash").count()},
        {"id": "sent", "name": "已发送", "icon": "Send", "count": base_q.filter(Mail.folder == "sent").count()},
        {"id": "drafts", "name": "草稿箱", "icon": "FileText", "count": base_q.filter(Mail.folder == "drafts").count()},
        {"id": "trash", "name": "已删除", "icon": "Trash2", "count": base_q.filter(Mail.folder == "trash").count()},
    ]

@app.get("/api/tags")
def list_tags(request: Request, db: Session = Depends(get_db)):
    user = require_current_user(request, db)
    return db.query(Tag).filter(owned_user_id_filter(Tag.user_id, user)).all()

# ----------------- MAILS QUERY & CRUD -----------------
def apply_mail_scope_filters(
    query,
    db: Session,
    domain_id: Optional[int] = None,
    mailbox_id: Optional[int] = None,
    label_id: Optional[int] = None,
    smart_filter: Optional[str] = None,
    group_id: Optional[int] = None,
    role: Optional[str] = None,
    tag: Optional[str] = None,
    recipient_domain: Optional[str] = None,
    recipient_address: Optional[str] = None,
    accessible_mailbox_ids: Optional[List[int]] = None,
    user: Optional[User] = None,
):
    query = query.filter(Mail.is_deleted == False)
    if accessible_mailbox_ids is not None:
        if not accessible_mailbox_ids:
            return query.filter(Mail.id == -1)
        query = query.filter(Mail.mailbox_id.in_(accessible_mailbox_ids))
    if mailbox_id:
        query = query.filter(Mail.mailbox_id == mailbox_id)
    elif label_id is not None:
        if label_id == 0:
            if user is not None:
                u_lbls = db.query(MailboxLabel.id).filter(owned_user_id_filter(MailboxLabel.user_id, user))
                assigned_mbs = db.query(MailboxLabelMapping.mailbox_id).filter(MailboxLabelMapping.label_id.in_(u_lbls)).distinct()
            else:
                assigned_mbs = db.query(MailboxLabelMapping.mailbox_id).distinct()
            query = query.filter(Mail.mailbox_id.notin_(assigned_mbs))
        else:
            if user is not None:
                u_lbl = db.query(MailboxLabel.id).filter(
                    MailboxLabel.id == label_id, owned_user_id_filter(MailboxLabel.user_id, user)
                ).first()
                if not u_lbl:
                    return query.filter(Mail.id == -1)
            mb_ids = db.query(MailboxLabelMapping.mailbox_id).filter(MailboxLabelMapping.label_id == label_id)
            query = query.filter(Mail.mailbox_id.in_(mb_ids))
    elif smart_filter == "unread":
        query = query.filter(Mail.is_read == False, Mail.folder == "inbox")
    elif smart_filter == "vip":
        vip_mb_ids = db.query(Mailbox.id).filter(Mailbox.is_vip == True)
        if accessible_mailbox_ids is not None:
            vip_mb_ids = vip_mb_ids.filter(Mailbox.id.in_(accessible_mailbox_ids))
        query = query.filter(Mail.mailbox_id.in_(vip_mb_ids))
    elif group_id:
        if user is not None:
            u_grp = db.query(MailboxGroup.id).filter(
                MailboxGroup.id == group_id, owned_user_id_filter(MailboxGroup.user_id, user)
            ).first()
            if not u_grp:
                return query.filter(Mail.id == -1)
        query = query.join(Mailbox).filter(Mailbox.group_id == group_id)
    elif domain_id:
        query = query.join(Mailbox).filter(Mailbox.domain_id == domain_id)
    elif role:
        query = query.join(Mailbox).filter(Mailbox.role == role)

    if tag:
        escaped_tag = _escape_like(json.dumps(tag, ensure_ascii=False))
        query = query.filter(Mail.tags_json.ilike(f"%{escaped_tag}%", escape="\\"))
    if recipient_domain and recipient_domain.strip():
        query = query.filter(
            Mail.recipient_domain == recipient_domain.strip().lower().lstrip("@")
        )
    if recipient_address and recipient_address.strip():
        query = query.filter(
            Mail.recipient_address == recipient_address.strip().lower()
        )
    return query

@app.get("/api/mails")
def list_mails(
    request: Request,
    domain_id: Optional[int] = None,
    mailbox_id: Optional[int] = None,
    label_id: Optional[int] = None,
    smart_filter: Optional[str] = None,
    group_id: Optional[int] = None,
    role: Optional[str] = None,
    tag: Optional[str] = None,
    recipient_domain: Optional[str] = None,
    recipient_address: Optional[str] = None,
    folder: str = "inbox",
    search: Optional[str] = None,
    force_sync: bool = False,
    include_body: bool = False,
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db)
):
    user = require_current_user(request, db)
    is_csrf_safe_header = request.headers.get("x-requested-with", "").strip().lower() == "prismmail"
    effective_force_sync = bool(force_sync) and (
        getattr(request.state, "auth_type", "") != "session" or is_csrf_safe_header
    )
    _sync_user_maildir(db, user, force=effective_force_sync)
    accessible_ids = get_user_accessible_mailbox_ids(db, user)
    query = apply_mail_scope_filters(
        db.query(Mail), db,
        domain_id=domain_id, mailbox_id=mailbox_id, label_id=label_id,
        smart_filter=smart_filter, group_id=group_id, role=role, tag=tag,
        recipient_domain=recipient_domain, recipient_address=recipient_address,
        accessible_mailbox_ids=accessible_ids, user=user,
    )

    if folder == "starred":
        query = query.filter(Mail.is_starred == True, Mail.folder != "trash")
    else:
        query = query.filter(Mail.folder == folder)

    if search:
        p = f"%{_escape_like(search.strip())}%"
        query = query.filter(
            or_(
                Mail.subject.ilike(p, escape="\\"),
                Mail.sender.ilike(p, escape="\\"),
                Mail.recipient.ilike(p, escape="\\"),
                Mail.recipient_address.ilike(p, escape="\\"),
                Mail.recipient_domain.ilike(p, escape="\\"),
                Mail.preview.ilike(p, escape="\\"),
                Mail.body_text.ilike(p, escape="\\")
            )
        )

    total = query.count()
    mails = query.order_by(Mail.created_at.desc(), Mail.id.desc()).offset(offset).limit(limit).all()

    items = []
    for m in mails:
        entry: Dict[str, Any] = {
            "id": m.id,
            "mailbox_id": m.mailbox_id,
            "mailbox_address": m.mailbox.address if m.mailbox else "",
            "folder": m.folder,
            "sender": m.sender,
            "recipient": m.recipient,
            "recipient_address": getattr(m, "recipient_address", "") or "",
            "recipient_domain": getattr(m, "recipient_domain", "") or "",
            "subject": m.subject,
            "preview": m.preview,
            "has_attachments": m.has_attachments,
            "attachments": enrich_mail_attachments(m.id, m.attachments),
            "is_read": m.is_read,
            "is_starred": m.is_starred,
            "tags": m.tags,
            "created_at": format_utc_iso(m.created_at)
        }
        if include_body:
            entry["body_html"] = m.body_html
            entry["body_text"] = m.body_text
        items.append(entry)

    return {"total": total, "items": items}

@app.get("/api/mails/counts")
def get_mail_counts(
    request: Request,
    domain_id: Optional[int] = None,
    mailbox_id: Optional[int] = None,
    label_id: Optional[int] = None,
    smart_filter: Optional[str] = None,
    group_id: Optional[int] = None,
    role: Optional[str] = None,
    tag: Optional[str] = None,
    recipient_domain: Optional[str] = None,
    recipient_address: Optional[str] = None,
    db: Session = Depends(get_db)
):
    user = require_current_user(request, db)
    accessible_ids = get_user_accessible_mailbox_ids(db, user)
    q = apply_mail_scope_filters(
        db.query(Mail), db,
        domain_id=domain_id, mailbox_id=mailbox_id, label_id=label_id,
        smart_filter=smart_filter, group_id=group_id, role=role, tag=tag,
        recipient_domain=recipient_domain, recipient_address=recipient_address,
        accessible_mailbox_ids=accessible_ids, user=user,
    )
    return {
        "inbox": q.filter(Mail.folder == "inbox").count(),
        "inbox_unread": q.filter(Mail.folder == "inbox", Mail.is_read == False).count(),
        "starred": q.filter(Mail.is_starred == True, Mail.folder != "trash").count(),
        "sent": q.filter(Mail.folder == "sent").count(),
        "drafts": q.filter(Mail.folder == "drafts").count(),
        "trash": q.filter(Mail.folder == "trash").count(),
    }

@app.get("/api/recipient-domains")
def list_recipient_domains(request: Request, db: Session = Depends(get_db)):
    """原始收件人域树：domain → recipient address → count（当前用户权限范围内）。

    仅统计已分类的收到的邮件（sent/drafts 与已删除除外）。
    返回 {"total": N, "domains": [{"domain", "count", "unread_count",
    "recipients": [{"address", "count", "unread_count"}]}]}，
    域与地址均按 count 降序、名称升序。
    """
    user = require_current_user(request, db)
    accessible_ids = get_user_accessible_mailbox_ids(db, user)
    if not accessible_ids:
        return {"total": 0, "domains": []}
    rows = (
        db.query(
            Mail.recipient_domain,
            Mail.recipient_address,
            Mail.is_read,
            func.count(Mail.id),
        )
        .filter(
            Mail.is_deleted == False,
            Mail.mailbox_id.in_(accessible_ids),
            Mail.folder.notin_(["sent", "drafts"]),
            Mail.recipient_domain.isnot(None),
            Mail.recipient_domain != "",
            Mail.recipient_address.isnot(None),
            Mail.recipient_address != "",
        )
        .group_by(Mail.recipient_domain, Mail.recipient_address, Mail.is_read)
        .all()
    )
    tree: Dict[str, Dict[str, Any]] = {}
    total = 0
    for domain, address, is_read, count in rows:
        count = int(count or 0)
        total += count
        domain_node = tree.setdefault(
            domain, {"domain": domain, "count": 0, "unread_count": 0, "_recipients": {}}
        )
        domain_node["count"] += count
        if not is_read:
            domain_node["unread_count"] += count
        recipient_node = domain_node["_recipients"].setdefault(
            address, {"address": address, "count": 0, "unread_count": 0}
        )
        recipient_node["count"] += count
        if not is_read:
            recipient_node["unread_count"] += count
    domains = []
    for domain_node in tree.values():
        recipients = sorted(
            domain_node.pop("_recipients").values(),
            key=lambda r: (-r["count"], r["address"]),
        )
        domain_node["recipients"] = recipients
        domains.append(domain_node)
    domains.sort(key=lambda d: (-d["count"], d["domain"]))
    return {"total": total, "domains": domains}

# ----------------- 多渠道推送 outbox -----------------
# 渠道配置是部署级（env），状态/重试属运维动作，限管理员会话（同其他系统
# 设置接口）；响应只含 configured/partial 布尔与计数，不含任何 token/key。

@app.get("/api/push/status")
def get_push_status(request: Request, db: Session = Depends(get_db)):
    """各渠道配置状态（不泄露凭据）、规则摘要、outbox 按状态计数。"""
    require_admin_user(request, db, session_only=True)
    return push_status(db)


class PushRetryRequest(BaseModel):
    ids: Optional[List[int]] = None


@app.post("/api/push/retry-failed")
def post_push_retry_failed(
    request: Request,
    payload: Optional[PushRetryRequest] = None,
    db: Session = Depends(get_db),
):
    """把 failed 的 outbox 行重置为 pending 待 worker 重发（可指定 ids，缺省全部）。"""
    require_admin_user(request, db, session_only=True)
    reset = retry_failed_push(db, ids=payload.ids if payload else None)
    return {"reset": reset}


@app.get("/api/mails/{mail_id}")
def get_mail_detail(
    mail_id: int,
    request: Request,
    mark_read: bool = Query(True, description="Whether to mark the email as read upon fetching"),
    db: Session = Depends(get_db)
):
    user = require_current_user(request, db)
    accessible_ids = set(get_user_accessible_mailbox_ids(db, user))
    m = db.query(Mail).filter(Mail.id == mail_id, Mail.is_deleted == False).first()
    if not m or m.mailbox_id not in accessible_ids:
        raise HTTPException(status_code=404, detail="Mail not found")

    is_csrf_safe_header = request.headers.get("x-requested-with", "").strip().lower() == "prismmail"
    effective_mark_read = bool(mark_read) and (
        getattr(request.state, "auth_type", "") != "session" or is_csrf_safe_header
    )
    if effective_mark_read and not m.is_read:
        m.is_read = True
        db.commit()

    return {
        "id": m.id,
        "mailbox_id": m.mailbox_id,
        "mailbox_address": m.mailbox.address if m.mailbox else "",
        "folder": m.folder,
        "sender": m.sender,
        "recipient": m.recipient,
        "recipient_address": getattr(m, "recipient_address", "") or "",
        "recipient_domain": getattr(m, "recipient_domain", "") or "",
        "subject": m.subject,
        "preview": m.preview,
        "body_html": m.body_html,
        "body_text": m.body_text,
        "has_attachments": m.has_attachments,
        "attachments": enrich_mail_attachments(m.id, m.attachments),
        "is_read": m.is_read,
        "is_starred": m.is_starred,
        "tags": m.tags,
        "dkim_valid": m.dkim_valid,
        "spf_valid": m.spf_valid,
        "ai_summary": m.ai_summary,
        "created_at": format_utc_iso(m.created_at)
    }


def _is_allowed_mail_storage_file(path_str: str) -> bool:
    if not path_str or path_str.startswith("imap://") or not os.path.isfile(path_str):
        return False
    norm_cand = os.path.normcase(os.path.realpath(path_str))
    for allowed_base in (ATTACHMENT_CACHE_DIR, VMAIL_DIR):
        if allowed_base and os.path.exists(allowed_base):
            norm_base = os.path.normcase(os.path.realpath(allowed_base))
            try:
                if os.path.commonpath([norm_base, norm_cand]) == norm_base:
                    return True
            except ValueError:
                continue
    return False


def load_raw_mime_message(db: Session, m: Mail):
    """Resolve and parse the underlying raw MIME EmailMessage from local Maildir, local cache, or IMAP."""
    # 1. Direct local file check (covers local Maildir and already-cached IMAP/Sent .eml files)
    if m.maildir_path and _is_allowed_mail_storage_file(m.maildir_path):
        try:
            with open(m.maildir_path, "rb") as f:
                return email.message_from_binary_file(f, policy=policy.default)
        except Exception:
            pass

    # 2. Local sent/attachment cache fallback by mail_id
    cache_by_id = os.path.join(ATTACHMENT_CACHE_DIR, f"mail_{m.id}.eml")
    if os.path.isfile(cache_by_id):
        try:
            with open(cache_by_id, "rb") as f:
                return email.message_from_binary_file(f, policy=policy.default)
        except Exception:
            pass

    mb = m.mailbox or db.query(Mailbox).filter(Mailbox.id == m.mailbox_id).first()

    # 3. Maildir moved-flag fallback (e.g. Dovecot moved message from new/ to cur/xxx:2,S)
    if mb and not mb.is_external and m.maildir_key and not m.maildir_key.startswith("imap:") and ":" in m.maildir_key:
        base_key = m.maildir_key.split(":", 1)[1]
        dom_name = mb.domain.name if mb.domain else ""
        if dom_name and os.path.exists(VMAIL_DIR):
            md_root = os.path.join(VMAIL_DIR, dom_name, mb.prefix, "Maildir")
            if not os.path.exists(md_root):
                md_root = os.path.join(VMAIL_DIR, dom_name, mb.prefix)
            sub_dirs = [
                "cur", "new",
                os.path.join(".Junk", "cur"), os.path.join(".Junk", "new"),
                os.path.join(".Sent", "cur"), os.path.join(".Sent", "new"),
                os.path.join(".Drafts", "cur"), os.path.join(".Drafts", "new"),
                os.path.join(".Trash", "cur"), os.path.join(".Trash", "new"),
            ]
            for rel_sub in sub_dirs:
                sdir = os.path.join(md_root, rel_sub)
                if not os.path.isdir(sdir):
                    continue
                for fname in os.listdir(sdir):
                    if fname.split(":2,")[0] == base_key:
                        candidate = os.path.join(sdir, fname)
                        if not os.path.islink(candidate) and _is_allowed_mail_storage_file(candidate):
                            m.maildir_path = candidate
                            db.commit()
                            with open(candidate, "rb") as f:
                                return email.message_from_binary_file(f, policy=policy.default)

    # 4. External IMAP fallback (check local IMAP cache first, otherwise fetch via UID PEEK and cache)
    if mb and mb.is_external and m.maildir_key and m.maildir_key.startswith("imap:"):
        parts = m.maildir_key.split(":")
        if len(parts) in (3, 4) and parts[1] == str(mb.id):
            uid_str = parts[-1].strip()
            validity = parts[2].strip() if len(parts) == 4 else ""
            if not uid_str.isascii() or not uid_str.isdecimal():
                return None
            if validity and (not validity.isascii() or not validity.isdecimal()):
                return None
            # Versioned messages can only be fetched in their original UID
            # namespace. Locally cached original MIME was checked above.
            if validity and validity != (mb.imap_uidvalidity or ""):
                return None
            if not validity and mb.imap_uidvalidity:
                return None
            safe_uid = uid_str
            suffix = f"{validity}_{safe_uid}" if validity else safe_uid
            imap_cache = os.path.join(ATTACHMENT_CACHE_DIR, f"imap_{mb.id}_{suffix}.eml")
            if os.path.isfile(imap_cache):
                with open(imap_cache, "rb") as f:
                    return email.message_from_binary_file(f, policy=policy.default)

            ext_pwd = mb.get_auth_password()
            if mb.imap_host and ext_pwd:
                try:
                    imap_ip = validate_external_mail_endpoint(mb.imap_host, int(mb.imap_port or 993))
                    ssl_ctx = ssl.create_default_context()
                    imap = SafeIMAP4_SSL(mb.imap_host, int(mb.imap_port or 993), imap_ip, ssl_ctx, timeout=18)
                    imap.login(mb.address, ext_pwd)
                    try:
                        imap._simple_command("ID", '("name" "PrismMail" "version" "3.2" "vendor" "PrismMail")')
                    except Exception:
                        pass
                    typ, _ = imap.select("INBOX", readonly=True)
                    raw_bytes = None
                    if typ == "OK":
                        # Do not fetch the same numeric UID from a reset mailbox.
                        live_uidvalidity = _read_imap_uidvalidity(imap)
                        if validity and live_uidvalidity != validity:
                            return None
                        if not validity and mb.imap_uidvalidity:
                            return None
                        typ_f, fetch_data = imap.uid("fetch", uid_str, "(BODY.PEEK[])")
                        if typ_f == "OK" and fetch_data:
                            for item in fetch_data:
                                if isinstance(item, tuple) and len(item) >= 2 and isinstance(item[1], bytes):
                                    raw_bytes = item[1]
                                    break
                    try:
                        imap.logout()
                    except Exception:
                        pass

                    if raw_bytes:
                        _write_private_bytes(imap_cache, raw_bytes)
                        m.maildir_path = imap_cache
                        db.commit()
                        return email.message_from_bytes(raw_bytes, policy=policy.default)
                except HTTPException:
                    raise
                except Exception as e:
                    raise HTTPException(status_code=502, detail=f"从外部 IMAP 服务器拉取原始邮件附件失败 ({type(e).__name__})")

    return None


def build_content_disposition(filename: str, inline: bool = False) -> str:
    disp_type = "inline" if inline else "attachment"
    clean_name = re.sub(r'[\r\n"]', "_", filename or "attachment")
    ascii_fallback = re.sub(r"[^\x20-\x7E]", "_", clean_name) or "attachment"
    encoded_utf8 = quote(clean_name, safe="")
    return f'{disp_type}; filename="{ascii_fallback}"; filename*=UTF-8\'\'{encoded_utf8}'


@app.get("/api/mails/{mail_id}/attachments")
@app.get("/api/agent/mails/{mail_id}/attachments", tags=["Agent Harness API"])
def list_or_inspect_mail_attachments(
    mail_id: int,
    request: Request,
    include_base64: bool = Query(False, description="是否内联返回附件的 base64 内容（适合中小文件供 Agent 一步获取）"),
    extract_text: bool = Query(False, description="是否自动提取文本类/PDF 附件的纯文本内容供 AI 阅读"),
    max_base64_mb: int = Query(15, ge=1, le=50, description="内联 base64 的单附件体积上限 (MB)"),
    db: Session = Depends(get_db)
):
    """List attachments for a mail with download URLs, SHA256, optional base64, and optional text/PDF extraction."""
    user = require_current_user(request, db)
    accessible_ids = set(get_user_accessible_mailbox_ids(db, user))
    m = db.query(Mail).filter(Mail.id == mail_id, Mail.is_deleted == False).first()
    if not m or m.mailbox_id not in accessible_ids:
        raise HTTPException(status_code=404, detail="Mail not found")
    _check_agent_policy(request, target_address=m.mailbox.address if m.mailbox else "")

    if not m.has_attachments and not m.attachments:
        return {"mail_id": m.id, "count": 0, "items": []}

    msg = load_raw_mime_message(db, m)
    if not msg:
        fallback_items = enrich_mail_attachments(m.id, m.attachments)
        return {"mail_id": m.id, "count": len(fallback_items), "raw_available": False, "items": fallback_items}

    parsed_atts = iter_mime_attachments(msg)
    max_bytes = max_base64_mb * 1024 * 1024
    items: List[Dict[str, Any]] = []
    for a in parsed_atts:
        raw_b: bytes = a["raw_bytes"]
        idx = a["index"]
        item: Dict[str, Any] = {
            "index": idx,
            "name": a["name"],
            "content_type": a["content_type"],
            "size": a["size"],
            "size_bytes": a["size_bytes"],
            "sha256": hashlib.sha256(raw_b).hexdigest(),
            "download_url": f"/api/mails/{m.id}/attachments/{idx}",
            "inline_url": f"/api/mails/{m.id}/attachments/{idx}?inline=1",
            "agent_download_url": f"/api/agent/mails/{m.id}/attachments/{idx}",
        }
        if extract_text:
            item["extracted_text"] = extract_attachment_text_preview(raw_b, a["content_type"], a["name"])
        if include_base64:
            if a["size_bytes"] <= max_bytes:
                item["content_base64"] = base64.b64encode(raw_b).decode("ascii")
            else:
                item["content_base64"] = None
                item["base64_omitted_reason"] = f"exceeds {max_base64_mb} MB; use agent_download_url for binary stream"
        items.append(item)

    return {"mail_id": m.id, "count": len(items), "raw_available": True, "items": items}


SAFE_INLINE_CONTENT_TYPES = {
    "application/pdf",
    "image/png",
    "image/jpeg",
    "image/gif",
    "image/webp",
}


@app.get("/api/mails/{mail_id}/attachments/{attachment_index}")
@app.get("/api/agent/mails/{mail_id}/attachments/{attachment_index}", tags=["Agent Harness API"])
def download_mail_attachment(
    mail_id: int,
    attachment_index: int,
    request: Request,
    inline: bool = Query(False, description="true 为浏览器内联预览（如 PDF/图片），false 为触发文件下载"),
    db: Session = Depends(get_db)
):
    """Stream or download the raw binary attachment by 0-based index (works for Web session & Agent Bearer API Key)."""
    user = require_current_user(request, db)
    accessible_ids = set(get_user_accessible_mailbox_ids(db, user))
    m = db.query(Mail).filter(Mail.id == mail_id, Mail.is_deleted == False).first()
    if not m or m.mailbox_id not in accessible_ids:
        raise HTTPException(status_code=404, detail="Mail not found")
    _check_agent_policy(request, target_address=m.mailbox.address if m.mailbox else "")

    msg = load_raw_mime_message(db, m)
    if not msg:
        raise HTTPException(status_code=404, detail="未找到该邮件的原始 MIME 文件，无法提取附件")

    parsed_atts = iter_mime_attachments(msg)
    if attachment_index < 0 or attachment_index >= len(parsed_atts):
        raise HTTPException(status_code=404, detail=f"附件索引越界（共 {len(parsed_atts)} 个附件）")

    target = parsed_atts[attachment_index]
    raw_bytes: bytes = target["raw_bytes"]
    ctype_low = (target["content_type"] or "application/octet-stream").split(";", 1)[0].strip().lower()
    allow_inline = bool(inline and ctype_low in SAFE_INLINE_CONTENT_TYPES)
    if allow_inline and ctype_low == "application/pdf":
        att_csp = "default-src 'none'; object-src 'self'; frame-ancestors 'self'"
    else:
        att_csp = "default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline'; sandbox"
    headers = {
        "Content-Disposition": build_content_disposition(target["name"], inline=allow_inline),
        "Content-Length": str(len(raw_bytes)),
        "X-Attachment-Name": quote(target["name"], safe=""),
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": att_csp,
        "X-Frame-Options": "SAMEORIGIN",
    }
    return Response(content=raw_bytes, media_type=target["content_type"], headers=headers)

# ----------------- REAL SMTP OUTBOUND SENDING -----------------
MAX_ATTACHMENT_COUNT = 10
MAX_SINGLE_ATTACHMENT_BYTES = 15 * 1024 * 1024
MAX_TOTAL_ATTACHMENTS_BYTES = 25 * 1024 * 1024
_MIME_TYPE_RE = re.compile(r"^[a-z0-9!#$&^_.+-]+/[a-z0-9!#$&^_.+-]+$")


class OutboundAttachmentInput(BaseModel):
    filename: str = Field(..., description="附件文件名，如 report.pdf")
    content_base64: str = Field(..., description="附件二进制内容的 Base64 编码字符串")
    content_type: Optional[str] = Field(None, description="可选 MIME 类型，如 application/pdf")


class MailSend(BaseModel):
    mailbox_id: Optional[int] = None
    # 发件身份 ID（GET /api/identities 返回的 id，如 "smtp:mailbox:12" /
    # "oauth2:3"）；与 mailbox_id 二选一，同时给出时必须指向同一邮箱。
    identity_id: Optional[str] = None
    recipient: str
    subject: str
    body_html: Optional[str] = ""
    body_text: Optional[str] = ""
    sender_name: Optional[str] = None
    attachments: Optional[List[OutboundAttachmentInput]] = None


def _format_outbound_from_header(mailbox: Mailbox, sender_name: Optional[str] = None) -> str:
    custom_name = (sender_name or "").strip()
    if any(ch in custom_name for ch in ("\r", "\n", "\x00")):
        raise HTTPException(status_code=400, detail="发件人名称不能包含换行符或控制字符")
    if custom_name:
        display_name = custom_name
    else:
        mb_name = re.sub(r"[\r\n\x00]+", " ", (mailbox.name or "").strip())
        if (
            mb_name
            and "@" not in mb_name
            and not mb_name.isdigit()
            and mb_name not in ("主邮箱", "默认邮箱", "默认管理员邮箱")
        ):
            if mb_name == mailbox.prefix and mb_name.isascii() and mb_name[0].isalpha():
                display_name = mb_name.capitalize()
            else:
                display_name = mb_name
        else:
            display_name = ""
    return formataddr((display_name, mailbox.address)) if display_name else mailbox.address


def deliver_and_record_outbound_mail(
    db: Session,
    mailbox: Mailbox,
    recipient_addr: str,
    subject: str,
    body_text: str,
    body_html: str,
    attachments: Optional[List[OutboundAttachmentInput]] = None,
    sender_name: Optional[str] = None,
    *,
    require_smtp: bool = False,
) -> Mail:
    sender_addr = mailbox.address
    recipient_addr = (recipient_addr or "").strip()
    clean_subject = (subject or "").strip()
    if any(ch in recipient_addr for ch in ("\r", "\n", "\x00")) or any(ch in clean_subject for ch in ("\r", "\n", "\x00")):
        raise HTTPException(status_code=400, detail="收件人或邮件主题不能包含换行符或控制字符")
    parsed_rcpts = getaddresses([recipient_addr])
    if (
        len(parsed_rcpts) != 1
        or not parsed_rcpts[0][1]
        or "@" not in parsed_rcpts[0][1]
        or ";" in recipient_addr
    ):
        raise HTTPException(status_code=400, detail="请输入有效的收件人邮箱地址")

    rcpt_display, rcpt_email = parsed_rcpts[0]
    att_list = attachments or []
    if len(att_list) > MAX_ATTACHMENT_COUNT:
        raise HTTPException(status_code=400, detail=f"单封邮件最多允许携带 {MAX_ATTACHMENT_COUNT} 个附件")

    plain_content = body_text or html_to_plain_text(body_html) or clean_subject
    html_content = body_html or f'<div dir="ltr">{html.escape(plain_content).replace(chr(10), "<br/>")}</div>'
    sender_domain = sender_addr.rsplit("@", 1)[1].strip() if "@" in sender_addr else "localhost"

    msg = EmailMessage()
    msg["Subject"] = clean_subject
    msg["From"] = _format_outbound_from_header(mailbox, sender_name=sender_name)
    msg["To"] = formataddr((rcpt_display, rcpt_email)) if rcpt_display else rcpt_email
    msg["Date"] = format_datetime(datetime.now(timezone.utc))
    msg["Message-ID"] = make_msgid(domain=sender_domain)
    msg.set_content(plain_content, cte="quoted-printable")
    if html_content:
        msg.add_alternative(html_content, subtype="html", cte="quoted-printable")

    recorded_atts: List[Dict[str, Any]] = []
    total_att_bytes = 0
    max_b64_chars = (MAX_SINGLE_ATTACHMENT_BYTES * 4 // 3) + 1024
    for idx, att in enumerate(att_list):
        fname = _sanitize_attachment_filename(att.filename, idx)
        b64_str = (att.content_base64 or "").strip()
        if "," in b64_str and b64_str.lower().startswith("data:"):
            b64_str = b64_str.split(",", 1)[1]
        if len(b64_str) > max_b64_chars:
            raise HTTPException(status_code=413, detail=f"附件 {fname} 超过单文件 15 MB 大小限制")
        try:
            raw_b = base64.b64decode(b64_str, validate=True)
        except Exception as e:
            raise HTTPException(status_code=400, detail=f"附件 {fname} 的 Base64 解码失败: {e}")

        if len(raw_b) > MAX_SINGLE_ATTACHMENT_BYTES:
            raise HTTPException(status_code=413, detail=f"附件 {fname} 超过单文件 15 MB 大小限制")
        total_att_bytes += len(raw_b)
        if total_att_bytes > MAX_TOTAL_ATTACHMENTS_BYTES:
            raise HTTPException(status_code=413, detail="附件总体积超过 25 MB 限制")

        raw_ct = (att.content_type or "").split(";", 1)[0].strip().lower()
        if _MIME_TYPE_RE.match(raw_ct):
            ctype = raw_ct
        else:
            ctype = (mimetypes.guess_type(fname)[0] or "application/octet-stream").lower()
        maintype, subtype = ctype.split("/", 1) if "/" in ctype else ("application", "octet-stream")
        msg.add_attachment(raw_b, maintype=maintype, subtype=subtype, filename=fname)
        recorded_atts.append({
            "index": idx,
            "name": fname,
            "content_type": f"{maintype}/{subtype}",
            "size": format_attachment_size(len(raw_b)),
            "size_bytes": len(raw_b),
        })

    # 发件身份通道分发：mailbox 天然对应一个 smtp 身份，投递实现即下方
    # 原有外部 SMTP / 本地 Postfix 路径（行为不变）。Web、Agent、MCP 三条
    # 发信路径都汇聚到本函数，故都经通道抽象；OAuth2 身份没有 mailbox、
    # 进不了本函数，在身份入口层（deliver_via_identity）以 501 明确拒绝。
    identity = identity_for_mailbox(mailbox)

    def _smtp_wire_send() -> None:
        ext_pwd = mailbox.get_auth_password()
        if require_smtp and mailbox.is_external and not (mailbox.smtp_host and ext_pwd):
            raise HTTPException(status_code=400, detail="外部邮箱未配置 SMTP 发信服务")
        if mailbox.is_external and mailbox.smtp_host and ext_pwd:
            try:
                smtp_port = int(mailbox.smtp_port or 465)
                smtp_ip = validate_external_mail_endpoint(mailbox.smtp_host, smtp_port)
                ssl_ctx = ssl.create_default_context()
                if smtp_port == 465:
                    with SafeSMTP_SSL(mailbox.smtp_host, smtp_port, smtp_ip, ssl_ctx, timeout=20) as s:
                        s.login(sender_addr, ext_pwd)
                        s.send_message(msg, from_addr=sender_addr, to_addrs=[rcpt_email])
                else:
                    with SafeSMTP(mailbox.smtp_host, smtp_port, smtp_ip, timeout=20) as s:
                        s.ehlo()
                        s.starttls(context=ssl_ctx)
                        s.ehlo()
                        s.login(sender_addr, ext_pwd)
                        s.send_message(msg, from_addr=sender_addr, to_addrs=[rcpt_email])
            except HTTPException:
                raise
            except Exception as e:
                raise HTTPException(
                    status_code=502,
                    detail=f"外部邮箱 ({sender_addr} -> {mailbox.smtp_host}:{mailbox.smtp_port}) SMTP 发信失败 ({type(e).__name__})"
                )
        else:
            try:
                with smtplib.SMTP("127.0.0.1", 25, local_hostname=sender_domain, timeout=15) as s:
                    s.send_message(msg, from_addr=sender_addr, to_addrs=[rcpt_email])
            except Exception as e:
                if require_smtp or os.environ.get("PRISM_DEV_ALLOW_LOCAL_SAVE", "").strip() != "1":
                    raise HTTPException(status_code=502, detail=f"本地 Postfix 投递失败: {e}")
                print(f"SMTP delivery notice (dev local save): {e}")

    dispatch_send(identity, _smtp_wire_send)

    new_mail = Mail(
        mailbox_id=mailbox.id,
        folder="sent",
        sender=sender_addr,
        recipient=recipient_addr,
        subject=clean_subject,
        preview=build_clean_preview(plain_content, html_content),
        body_html=html_content,
        body_text=plain_content,
        has_attachments=bool(recorded_atts),
        attachments_json=json.dumps(recorded_atts, ensure_ascii=False),
        is_read=True,
        is_deleted=False,
        created_at=datetime.now(timezone.utc).replace(tzinfo=None)
    )
    db.add(new_mail)
    db.commit()
    db.refresh(new_mail)

    if recorded_atts:
        try:
            sent_eml = os.path.join(ATTACHMENT_CACHE_DIR, f"mail_{new_mail.id}.eml")
            _write_private_bytes(sent_eml, msg.as_bytes())
            new_mail.maildir_path = sent_eml
            db.commit()
        except Exception:
            pass

    return new_mail

def deliver_via_identity(db: Session, identity, **kwargs) -> Mail:
    """按发件身份投递：smtp 身份走原有 mailbox 路径；oauth2 身份通道
    尚未实现，抛 501 明确报错——绝不降级到其他身份发出、不记已发送。"""
    try:
        return dispatch_send(
            identity,
            lambda: deliver_and_record_outbound_mail(db=db, mailbox=identity.mailbox, **kwargs),
        )
    except ChannelNotImplementedError as exc:
        raise HTTPException(status_code=501, detail=str(exc)) from None


@app.post("/api/mails")
def send_mail(payload: MailSend, request: Request, db: Session = Depends(get_db)):
    user = require_current_user(request, db)
    if not is_user_admin(user) and not get_admin_cap(user=user).get("can_send", True):
        raise HTTPException(status_code=403, detail="管理员未开启您的发信权限")
    if payload.identity_id:
        identity = resolve_identity(db, user, payload.identity_id, owned_mailbox_filter(user))
        if not identity:
            raise HTTPException(status_code=404, detail="Identity not found")
        if payload.mailbox_id and identity.mailbox_id != payload.mailbox_id:
            raise HTTPException(status_code=400, detail="identity_id 与 mailbox_id 不一致")
        new_mail = deliver_via_identity(
            db,
            identity,
            recipient_addr=payload.recipient,
            subject=payload.subject,
            body_text=payload.body_text or "",
            body_html=payload.body_html or "",
            attachments=payload.attachments,
            sender_name=payload.sender_name,
        )
        return {"status": "success", "id": new_mail.id, "message": "邮件已投递至 Postfix"}
    if not payload.mailbox_id:
        raise HTTPException(status_code=400, detail="mailbox_id 或 identity_id 必填其一")
    mailbox = db.query(Mailbox).filter(Mailbox.id == payload.mailbox_id, owned_mailbox_filter(user)).first()
    if not mailbox:
        raise HTTPException(status_code=404, detail="Mailbox not found")

    new_mail = deliver_and_record_outbound_mail(
        db=db,
        mailbox=mailbox,
        recipient_addr=payload.recipient,
        subject=payload.subject,
        body_text=payload.body_text or "",
        body_html=payload.body_html or "",
        attachments=payload.attachments,
        sender_name=payload.sender_name,
    )
    return {"status": "success", "id": new_mail.id, "message": "邮件已投递至 Postfix"}


# ----------------- SEND IDENTITIES（发件身份通道） -----------------
# GET 列身份（smtp 派生自邮箱 + oauth2 占位行），不泄露任何凭据；
# POST 只创建 oauth2 身份占位（元数据），不接受令牌——令牌将来由
# OAuth2 授权流程写入。两端点均不在 API Key 路径白名单内（中间件
# 对 api_key 返回 403），与外部邮箱管理一致，仅登录会话可用。

@app.get("/api/identities")
def get_identities(request: Request, db: Session = Depends(get_db)):
    user = require_current_user(request, db)
    items = [identity.serialize() for identity in list_identities(db, user, owned_mailbox_filter(user))]
    return {"total": len(items), "items": items}


class SendIdentityCreate(BaseModel):
    address: str
    channel_type: str  # oauth2_graph | oauth2_gmail（smtp 身份由邮箱派生，不可创建）
    display_name: Optional[str] = ""
    provider: Optional[str] = ""
    oauth_client_id: Optional[str] = ""
    oauth_tenant: Optional[str] = ""
    scopes: Optional[str] = ""


@app.post("/api/identities")
def create_identity(payload: SendIdentityCreate, request: Request, db: Session = Depends(get_db)):
    user = require_current_user(request, db)
    channel_type = (payload.channel_type or "").strip()
    if channel_type not in OAUTH2_CHANNELS:
        raise HTTPException(
            status_code=400,
            detail="仅可创建 oauth2_graph / oauth2_gmail 身份占位；smtp 身份由邮箱派生",
        )
    address = _normalize_email_address(payload.address)
    if not address:
        raise HTTPException(status_code=400, detail="请输入有效的发件邮箱地址")
    existing = (
        db.query(SendIdentity)
        .filter(
            SendIdentity.user_id == user.id,
            SendIdentity.address == address,
            SendIdentity.channel_type == channel_type,
        )
        .first()
    )
    if existing:
        raise HTTPException(status_code=409, detail="该地址的此通道身份已存在")
    row = SendIdentity(
        user_id=user.id,
        address=address,
        display_name=(payload.display_name or "").strip()[:100],
        channel_type=channel_type,
        provider=(payload.provider or "").strip()[:50] or CHANNEL_DEFAULT_PROVIDER[channel_type],
        oauth_client_id=(payload.oauth_client_id or "").strip()[:255],
        oauth_tenant=(payload.oauth_tenant or "").strip()[:100],
        scopes=(payload.scopes or "").strip()[:2000],
    )
    db.add(row)
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status_code=409, detail="该地址的此通道身份已存在") from None
    db.refresh(row)
    return {"status": "created", "identity": identity_for_row(row).serialize()}

class MailUpdate(BaseModel):
    is_read: Optional[bool] = None
    is_starred: Optional[bool] = None
    folder: Optional[str] = None
    tags: Optional[List[str]] = None

@app.patch("/api/mails/{mail_id}")
def update_mail(mail_id: int, payload: MailUpdate, request: Request, db: Session = Depends(get_db)):
    user = require_current_user(request, db)
    accessible_ids = set(get_user_accessible_mailbox_ids(db, user))
    m = db.query(Mail).filter(Mail.id == mail_id, Mail.is_deleted == False).first()
    if not m or m.mailbox_id not in accessible_ids:
        raise HTTPException(status_code=404, detail="Mail not found")

    if payload.is_read is not None:
        m.is_read = payload.is_read
    if payload.is_starred is not None:
        m.is_starred = payload.is_starred
    if payload.folder is not None:
        if payload.folder not in ("inbox", "sent", "drafts", "trash"):
            raise HTTPException(status_code=400, detail="无效的文件夹名称")
        m.folder = payload.folder
    if payload.tags is not None:
        m.tags = payload.tags

    db.commit()
    return {"status": "success"}

@app.delete("/api/mails/{mail_id}")
def delete_mail(mail_id: int, request: Request, permanent: bool = False, db: Session = Depends(get_db)):
    user = require_current_user(request, db)
    accessible_ids = set(get_user_accessible_mailbox_ids(db, user))
    m = db.query(Mail).filter(Mail.id == mail_id).first()
    if not m or m.mailbox_id not in accessible_ids:
        raise HTTPException(status_code=404, detail="Mail not found")

    if permanent or m.folder == "trash":
        # Soft-delete + remove underlying Maildir/cache file so sync_maildir_to_db never resurrects it
        m.is_deleted = True
        _cleanup_mail_cache_files([m])
        if m.maildir_path and _is_allowed_mail_storage_file(m.maildir_path):
            try:
                os.remove(os.path.realpath(m.maildir_path))
            except Exception:
                pass
    else:
        m.folder = "trash"

    db.commit()
    return {"status": "deleted"}


class MailBulkScopePayload(BaseModel):
    folder: str = "inbox"
    domain_id: Optional[int] = None
    mailbox_id: Optional[int] = None
    label_id: Optional[int] = None
    smart_filter: Optional[str] = None
    group_id: Optional[int] = None
    role: Optional[str] = None
    tag: Optional[str] = None
    search: Optional[str] = None
    unread_only: bool = False
    permanent: bool = False


_VALID_BULK_FOLDERS = ("inbox", "sent", "drafts", "trash", "starred", "archive", "junk")


def _build_scoped_mail_query(db: Session, payload: MailBulkScopePayload, user: User):
    folder = (payload.folder or "inbox").strip().lower()
    if folder not in _VALID_BULK_FOLDERS:
        raise HTTPException(status_code=400, detail="无效的文件夹名称")

    accessible_ids = get_user_accessible_mailbox_ids(db, user)
    query = apply_mail_scope_filters(
        db.query(Mail),
        db,
        domain_id=payload.domain_id,
        mailbox_id=payload.mailbox_id,
        label_id=payload.label_id,
        smart_filter=payload.smart_filter,
        group_id=payload.group_id,
        role=payload.role,
        tag=payload.tag,
        accessible_mailbox_ids=accessible_ids,
        user=user,
    )
    if folder == "starred":
        query = query.filter(Mail.is_starred == True, Mail.folder != "trash")
    else:
        query = query.filter(Mail.folder == folder)

    if payload.search and payload.search.strip():
        p = f"%{_escape_like(payload.search.strip())}%"
        query = query.filter(
            or_(
                Mail.subject.ilike(p, escape="\\"),
                Mail.sender.ilike(p, escape="\\"),
                Mail.recipient.ilike(p, escape="\\"),
                Mail.preview.ilike(p, escape="\\"),
                Mail.body_text.ilike(p, escape="\\"),
            )
        )

    if payload.unread_only:
        query = query.filter(Mail.is_read == False)

    return query, folder


@app.post("/api/mails/bulk-read")
def bulk_mark_mails_read(payload: MailBulkScopePayload, request: Request, db: Session = Depends(get_db)):
    user = require_current_user(request, db)
    query, _ = _build_scoped_mail_query(db, payload, user)
    unread_ids = [row[0] for row in query.filter(Mail.is_read == False).with_entities(Mail.id).all()]
    if not unread_ids:
        return {"status": "success", "updated_count": 0}

    chunk_size = 500
    for i in range(0, len(unread_ids), chunk_size):
        chunk = unread_ids[i : i + chunk_size]
        db.query(Mail).filter(Mail.id.in_(chunk)).update(
            {Mail.is_read: True},
            synchronize_session=False,
        )
    db.commit()
    return {"status": "success", "updated_count": len(unread_ids)}


@app.post("/api/mails/bulk-delete")
def bulk_delete_mails(payload: MailBulkScopePayload, request: Request, db: Session = Depends(get_db)):
    user = require_current_user(request, db)
    query, folder = _build_scoped_mail_query(db, payload, user)
    is_permanent = bool(payload.permanent or folder == "trash")

    if is_permanent:
        rows = query.all()
        if not rows:
            return {"status": "deleted", "deleted_count": 0, "permanent": True}
        _cleanup_mail_cache_files(rows)
        for m in rows:
            m.is_deleted = True
            if m.maildir_path and _is_allowed_mail_storage_file(m.maildir_path):
                try:
                    os.remove(os.path.realpath(m.maildir_path))
                except Exception:
                    pass
        db.commit()
        return {"status": "deleted", "deleted_count": len(rows), "permanent": True}

    mail_ids = [row[0] for row in query.with_entities(Mail.id).all()]
    if not mail_ids:
        return {"status": "trashed", "deleted_count": 0, "permanent": False}

    chunk_size = 500
    for i in range(0, len(mail_ids), chunk_size):
        chunk = mail_ids[i : i + chunk_size]
        db.query(Mail).filter(Mail.id.in_(chunk)).update(
            {Mail.folder: "trash"},
            synchronize_session=False,
        )
    db.commit()
    return {"status": "trashed", "deleted_count": len(mail_ids), "permanent": False}

# ==============================================================================
# EXTERNAL AI AGENT / HARNESS API SUITE (FOR HERMES & AUTOMATION AGENTS)
# ==============================================================================
def serialize_agent_mail(m: Mail, include_body: bool = True, include_html: bool = False) -> Dict[str, Any]:
    safe_body, mime_mismatch = resolve_safe_mail_text(m.body_html, m.body_text)
    codes = extract_verification_codes(m.subject, safe_body)
    vis_links = extract_visible_links(m.body_html, fallback_text=safe_body, limit=20)
    links = prioritize_agent_links(m.subject, safe_body, "", all_links=vis_links)
    clean_preview = build_clean_preview(safe_body, "", max_len=140) if (safe_body or m.body_html) else strip_invisible_chars(m.preview or "")[:140]
    data: Dict[str, Any] = {
        "id": m.id,
        "mailbox_id": m.mailbox_id,
        "mailbox_address": m.mailbox.address if m.mailbox else "",
        "folder": m.folder,
        "sender": strip_invisible_chars(m.sender or ""),
        "sender_email": parseaddr(m.sender or "")[1] or (m.sender or ""),
        "recipient": strip_invisible_chars(m.recipient or ""),
        "recipient_address": getattr(m, "recipient_address", "") or "",
        "recipient_domain": getattr(m, "recipient_domain", "") or "",
        "subject": strip_invisible_chars(m.subject or ""),
        "preview": clean_preview,
        "mime_body_mismatch": mime_mismatch,
        "verification_code": codes[0] if codes else None,
        "verification_codes": codes,
        "links": links,
        "is_read": m.is_read,
        "is_starred": m.is_starred,
        "tags": m.tags,
        "has_attachments": m.has_attachments,
        "attachments": enrich_mail_attachments(m.id, m.attachments),
        "ai_summary": m.ai_summary,
        "created_at": format_utc_iso(m.created_at),
        "received_at": format_utc_iso(m.received_at or m.created_at),
    }
    if include_body:
        data["body_text"] = safe_body
    if include_html:
        data["body_html"] = m.body_html
    return data

def parse_since_param(since: Optional[str]) -> Optional[datetime]:
    if not since:
        return None
    s = since.strip()
    # Support relative shorthand: 15m, 2h, 7d
    m = re.match(r"^(\d+)\s*([smhd])$", s, re.IGNORECASE)
    if m:
        val = int(m.group(1))
        unit = m.group(2).lower()
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        if unit == "s":
            return now - timedelta(seconds=val)
        if unit == "m":
            return now - timedelta(minutes=val)
        if unit == "h":
            return now - timedelta(hours=val)
        if unit == "d":
            return now - timedelta(days=val)
    try:
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.fromisoformat(s)
        return normalize_to_utc_naive(dt)
    except Exception:
        return None

@app.get("/api/agent/spec", tags=["Agent Harness API"], deprecated=True)
def get_agent_api_spec():
    """Deprecated self-describing spec; connect AI Agents via Native MCP Streamable HTTP at `/mcp`."""
    return {
        "service": "PrismMail Agent Harness API",
        "version": "3.1.0",
        "deprecated": True,
        "mcp_endpoint": "/mcp",
        "deprecation_notice": "Deprecated: connect AI Agents via Native Remote MCP (Streamable HTTP) at POST /mcp instead of /api/agent/spec.",
        "endpoints": [
            {
                "method": "GET",
                "path": "/api/agent/mails",
                "description": "查询/轮询邮件列表，默认附带清洗后的纯文本正文 (body_text)、自动提取的验证码 (verification_codes) 与链接 (links)",
                "params": ["address", "mailbox_id", "domain", "folder", "unread_only", "since", "sender", "subject", "search", "include_body", "include_html", "mark_read", "limit"]
            },
            {
                "method": "GET",
                "path": "/api/agent/mails/latest",
                "description": "一键获取指定邮箱(或全局)最新的一封邮件、正文、验证码与验证链接",
                "params": ["address", "sender", "subject", "unread_only", "within_minutes", "mark_read"]
            },
            {
                "method": "GET",
                "path": "/api/agent/code",
                "description": "快速提取近期（默认 30 分钟内）最新验证码/OTP 或验证链接（Magic Link）的极简接口",
                "params": ["address", "sender", "subject", "unread_only", "within_minutes", "mark_read"]
            },
            {
                "method": "GET",
                "path": "/api/agent/mails/{mail_id}",
                "description": "读取单封邮件的完整结构化内容（供外部 AI 总结、提取或深入分析，含每个附件的 agent_download_url）",
                "params": ["mark_read", "include_html"]
            },
            {
                "method": "GET",
                "path": "/api/agent/mails/{mail_id}/attachments",
                "description": "获取指定邮件的所有附件清单、SHA256、下载链接，可选内联返回 Base64 或提取 PDF/文本附件的纯文本内容",
                "params": ["include_base64", "extract_text", "max_base64_mb"]
            },
            {
                "method": "GET",
                "path": "/api/agent/mails/{mail_id}/attachments/{attachment_index}",
                "description": "按 0 起始索引直接流式下载原始二进制附件文件（可直接转推至 Telegram sendDocument / sendPhoto）",
                "params": ["inline"]
            },
            {
                "method": "POST",
                "path": "/api/agent/mails/{mail_id}/summary",
                "description": "供外部 AI Agent 读取邮件原文进行总结，或将 AI 生成的总结/分类/标签写回存储",
                "body": {"summary": "可选: 写回总结文本", "category": "可选: 分类", "action_items": ["可选: 待办列表"], "tags": ["可选: 标签列表"], "mark_read": False}
            },
            {
                "method": "POST",
                "path": "/api/agent/send",
                "description": "供 Agent 直接通过邮箱地址发送新邮件（支持自动创建发件邮箱与携带 Base64 附件）",
                "body": {"from_address": "admin@example.com", "to": "target@example.com", "subject": "主题", "text": "纯文本内容", "html": "可选HTML", "attachments": [{"filename": "report.pdf", "content_base64": "...", "content_type": "application/pdf"}], "auto_create_mailbox": True}
            },
            {
                "method": "POST",
                "path": "/api/agent/reply",
                "description": "供 Agent 针对某封邮件 (mail_id) 直接发送回复（可选携带 Base64 附件）",
                "body": {"mail_id": 1, "text": "回复内容", "html": "可选HTML", "attachments": []}
            },
            {
                "method": "GET",
                "path": "/api/agent/mailboxes",
                "description": "列出所有可用邮箱及未读数"
            },
            {
                "method": "POST",
                "path": "/api/agent/mailboxes",
                "description": "供 Agent 一键创建并开通新邮箱（需 allow_provision=true，自动同步 Postfix + Dovecot + Maildir）",
                "body": {"address": "bot1@example.com", "name": "Agent 专属邮箱", "role": "bot"}
            },
            {
                "method": "POST",
                "path": "/api/agent/triage",
                "description": "批量整理邮件（标记已读/星标、移入 inbox/archive/trash、更新标签与摘要；需 allow_triage=true，禁止永久删除）",
                "body": {"mail_ids": [1], "is_read": True, "folder": "archive", "tags": ["已归档"]}
            },
            {
                "method": "POST",
                "path": "/api/agent/drafts",
                "description": "创建本地邮件草稿供人工在 Web 界面审核发送（零 SMTP 外发，需 allow_triage=true）",
                "body": {"to": "target@example.com", "subject": "主题", "text": "草稿正文", "from_address": "admin@example.com", "reply_to_mail_id": None}
            }
        ]
    }

def _check_agent_policy(
    request: Request,
    target_address: Optional[str] = None,
    is_send: bool = False,
    is_sync: bool = False,
    is_provision: bool = False,
    is_triage: bool = False,
) -> Optional[dict]:
    if getattr(request.state, "auth_type", "") != "api_key":
        return None
    uid = getattr(request.state, "api_key_user_id", None)
    pol = get_agent_policy(user_id=uid)
    if is_send and not pol.get("allow_send", False):
        raise HTTPException(status_code=403, detail="当前 API Key 策略禁止发信操作 (allow_send=false)")
    if is_provision and not pol.get("allow_provision", False):
        raise HTTPException(status_code=403, detail="当前 API Key 策略禁止开通新邮箱 (allow_provision=false)")
    if is_triage and not pol.get("allow_triage", True):
        raise HTTPException(status_code=403, detail="当前 API Key 策略禁止整理邮件或保存草稿 (allow_triage=false)")
    if is_sync and not pol.get("allow_sync", True):
        raise HTTPException(status_code=403, detail="当前 API Key 策略禁止触发外部同步 (allow_sync=false)")
    allowed = pol.get("allowed_addresses") or []
    if allowed and target_address is not None:
        clean_target = target_address.strip().lower()
        if "@" in clean_target:
            if clean_target not in allowed:
                raise HTTPException(status_code=403, detail="当前 API Key 无权访问该邮箱")
        else:
            if not any(a.split("@", 1)[0] == clean_target for a in allowed):
                raise HTTPException(status_code=403, detail="当前 API Key 无权访问该邮箱")
    return pol


def _is_csrf_safe_get_mutation(request: Request) -> bool:
    if getattr(request.state, "auth_type", "") != "session":
        return True
    return request.headers.get("x-requested-with", "").strip().lower() == "prismmail"


def _effective_agent_allowed_addrs(db: Session, user: User, pol: Optional[dict]) -> Optional[List[str]]:
    """Intersect user's owned mailbox addresses with `pol['allowed_addresses']` (None only for unrestricted admin)."""
    pol_allowed = [a.strip().lower() for a in (pol.get("allowed_addresses") or []) if a.strip()] if pol else []
    if is_user_admin(user):
        if pol_allowed:
            return pol_allowed
        return None
    owned = [
        r[0].strip().lower()
        for r in db.query(Mailbox.address).filter(Mailbox.owner_id == user.id).all()
        if r[0]
    ]
    if pol_allowed:
        pol_set = set(pol_allowed)
        return [a for a in owned if a in pol_set]
    return owned


@app.get("/api/agent/mails", tags=["Agent Harness API"])
def agent_list_mails(
    request: Request,
    address: Optional[str] = Query(None, description="邮箱地址或前缀，如 admin@example.com 或 admin"),
    mailbox_id: Optional[int] = Query(None, description="邮箱 ID"),
    domain: Optional[str] = Query(None, description="域名过滤，如 example.com"),
    folder: str = Query("inbox", description="inbox | sent | drafts | trash | all"),
    unread_only: bool = Query(False, description="是否仅返回未读邮件"),
    since: Optional[str] = Query(None, description="起始时间 (ISO 时间戳 或 15m / 2h / 7d)"),
    sender: Optional[str] = Query(None, description="发件人包含关键字"),
    subject: Optional[str] = Query(None, description="主题包含关键字"),
    recipient_domain: Optional[str] = Query(None, description="原始收件人域过滤，如 aploa.com"),
    recipient_address: Optional[str] = Query(None, description="原始收件人地址过滤，如 test@aploa.com"),
    search: Optional[str] = Query(None, description="全文检索关键字"),
    include_body: bool = Query(True, description="是否返回纯文本正文 body_text"),
    include_html: bool = Query(False, description="是否返回原始 HTML body_html"),
    mark_read: bool = Query(False, description="读取后是否自动标记为已读"),
    limit: int = Query(20, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db)
):
    """Query emails for AI Agents (Hermes) with clean plain text and extracted codes/links."""
    user = require_current_user(request, db)
    adm = is_user_admin(user)
    pol = _check_agent_policy(
        request,
        target_address=address if address else None,
        is_triage=mark_read and _is_csrf_safe_get_mutation(request),
    )
    allow_get_mutation = _is_csrf_safe_get_mutation(request)
    eff_allowed = _effective_agent_allowed_addrs(db, user, pol)
    pre_sync_ids = get_user_accessible_mailbox_ids(db, user) if mailbox_id else None
    if eff_allowed is None or len(eff_allowed) > 0:
        has_local_target = bool(mailbox_id or address or domain or eff_allowed)
        sync_maildir_to_db(
            db,
            force=has_local_target,
            sync_external=False,
            target_mailbox_id=mailbox_id if (not mailbox_id or mailbox_id in (pre_sync_ids or [])) else None,
            target_address=address,
            target_domain=domain,
            allowed_addresses=eff_allowed,
        )
        if not pol or pol.get("allow_sync", True):
            sync_target_external_mailboxes_for_agent(
                db,
                mailbox_id=mailbox_id if (not mailbox_id or mailbox_id in (pre_sync_ids or [])) else None,
                address=address,
                domain=domain,
                allowed_addresses=eff_allowed,
                owner_user_id=user.id,
                owner_is_admin=adm,
            )
    accessible_ids = get_user_accessible_mailbox_ids(db, user)
    if not accessible_ids:
        return {"total": 0, "count": 0, "items": []}
    q = db.query(Mail).filter(Mail.is_deleted == False, Mail.mailbox_id.in_(accessible_ids))

    if folder == "starred":
        q = q.filter(Mail.is_starred == True, Mail.folder != "trash")
    elif folder != "all":
        q = q.filter(Mail.folder == folder)

    if mailbox_id:
        q = q.filter(Mail.mailbox_id == mailbox_id)
    elif address:
        addr = address.strip().lower()
        if "@" in addr:
            q = q.join(Mailbox).filter(Mailbox.address == addr)
        else:
            q = q.join(Mailbox).filter(Mailbox.prefix == addr)
    elif domain:
        dom = domain.strip().lower()
        q = q.join(Mailbox).join(Domain).filter(Domain.name == dom)

    if pol and pol.get("allowed_addresses"):
        q = q.filter(Mail.mailbox.has(Mailbox.address.in_(pol["allowed_addresses"])))

    if unread_only:
        q = q.filter(Mail.is_read == False)

    since_dt = parse_since_param(since)
    if since_dt:
        q = q.filter(Mail.created_at >= since_dt)

    if sender:
        q = q.filter(Mail.sender.ilike(f"%{_escape_like(sender.strip())}%", escape="\\"))
    if subject:
        q = q.filter(Mail.subject.ilike(f"%{_escape_like(subject.strip())}%", escape="\\"))
    if recipient_domain and recipient_domain.strip():
        q = q.filter(Mail.recipient_domain == recipient_domain.strip().lower().lstrip("@"))
    if recipient_address and recipient_address.strip():
        q = q.filter(Mail.recipient_address == recipient_address.strip().lower())
    if search:
        p = f"%{_escape_like(search.strip())}%"
        q = q.filter(
            or_(
                Mail.subject.ilike(p, escape="\\"),
                Mail.sender.ilike(p, escape="\\"),
                Mail.recipient.ilike(p, escape="\\"),
                Mail.recipient_address.ilike(p, escape="\\"),
                Mail.recipient_domain.ilike(p, escape="\\"),
                Mail.body_text.ilike(p, escape="\\")
            )
        )

    total = q.count()
    mails = q.order_by(Mail.created_at.desc(), Mail.id.desc()).offset(offset).limit(limit).all()

    if mark_read and allow_get_mutation and mails:
        for m in mails:
            if not m.is_read:
                m.is_read = True
        db.commit()

    items = [serialize_agent_mail(m, include_body=include_body, include_html=include_html) for m in mails]

    return {"total": total, "count": len(items), "items": items}

@app.get("/api/agent/mails/latest", tags=["Agent Harness API"])
@app.get("/api/agent/code", tags=["Agent Harness API"])
def agent_get_latest_mail_or_code(
    request: Request,
    address: Optional[str] = Query(None, description="目标邮箱地址或前缀，如 verify@example.com"),
    sender: Optional[str] = Query(None, description="发件人过滤，如 openai 或 noreply"),
    subject: Optional[str] = Query(None, description="主题过滤"),
    unread_only: bool = Query(False, description="是否仅限未读邮件"),
    within_minutes: Optional[int] = Query(None, ge=0, description="仅查找最近 N 分钟内的邮件（/api/agent/code 默认 30 分钟，传 0 不限制）"),
    mark_read: bool = Query(False, description="获取后是否标记为已读"),
    db: Session = Depends(get_db)
):
    """Fetch the single newest matching email, or newest recent OTP/magic-link candidate for /api/agent/code."""
    user = require_current_user(request, db)
    adm = is_user_admin(user)
    pol = _check_agent_policy(
        request,
        target_address=address if address else None,
        is_triage=mark_read and _is_csrf_safe_get_mutation(request),
    )
    allow_get_mutation = _is_csrf_safe_get_mutation(request)
    eff_allowed = _effective_agent_allowed_addrs(db, user, pol)
    if eff_allowed is None or len(eff_allowed) > 0:
        has_local_target = bool(address or eff_allowed)
        sync_maildir_to_db(
            db,
            force=has_local_target,
            sync_external=False,
            target_address=address,
            allowed_addresses=eff_allowed,
        )
        if not pol or pol.get("allow_sync", True):
            sync_target_external_mailboxes_for_agent(
                db,
                address=address,
                allowed_addresses=eff_allowed,
                owner_user_id=user.id,
                owner_is_admin=adm,
            )
    accessible_ids = get_user_accessible_mailbox_ids(db, user)
    if not accessible_ids:
        return {"found": False, "mail": None, "verification_code": None, "verification_codes": [], "links": []}
    q = db.query(Mail).filter(Mail.is_deleted == False, Mail.folder == "inbox", Mail.mailbox_id.in_(accessible_ids))

    if address:
        addr = address.strip().lower()
        if "@" in addr:
            q = q.join(Mailbox).filter(Mailbox.address == addr)
        else:
            q = q.join(Mailbox).filter(Mailbox.prefix == addr)

    if pol and pol.get("allowed_addresses"):
        q = q.filter(Mail.mailbox.has(Mailbox.address.in_(pol["allowed_addresses"])))

    if sender:
        q = q.filter(Mail.sender.ilike(f"%{_escape_like(sender.strip())}%", escape="\\"))
    if subject:
        q = q.filter(Mail.subject.ilike(f"%{_escape_like(subject.strip())}%", escape="\\"))
    if unread_only:
        q = q.filter(Mail.is_read == False)

    is_code_endpoint = request.url.path.rstrip("/") == "/api/agent/code"
    effective_window = DEFAULT_AGENT_CODE_WINDOW_MINUTES if (within_minutes is None and is_code_endpoint) else within_minutes
    if effective_window is not None and effective_window > 0:
        cutoff = datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(minutes=effective_window)
        q = q.filter(Mail.received_at >= cutoff)

    if is_code_endpoint:
        # Inspect recent candidates by server reception time newest-first using the
        # direct Mail.received_at index so future Date headers cannot poison selection.
        m = None
        candidates = q.order_by(Mail.received_at.desc(), Mail.id.desc()).limit(MAX_AGENT_CODE_SCAN).all()
        for cand in candidates:
            safe_cand_text, _ = resolve_safe_mail_text(cand.body_html, cand.body_text)
            vis_cand_links = extract_visible_links(cand.body_html, fallback_text=safe_cand_text, limit=20)
            if (
                extract_verification_codes(cand.subject, safe_cand_text)
                or extract_verification_links(cand.subject, safe_cand_text, "", all_links=vis_cand_links)
            ):
                m = cand
                break
    else:
        m = q.order_by(Mail.received_at.desc(), Mail.id.desc()).first()

    if not m:
        return {"found": False, "mail": None, "verification_code": None, "verification_codes": [], "links": []}

    if mark_read and allow_get_mutation and not m.is_read:
        m.is_read = True
        db.commit()

    data = serialize_agent_mail(m, include_body=True, include_html=False)

    return {
        "found": True,
        "verification_code": data["verification_code"],
        "verification_codes": data["verification_codes"],
        "links": data["links"],
        "mail": data
    }

@app.get("/api/agent/mails/{mail_id}", tags=["Agent Harness API"])
def agent_get_mail_detail(
    mail_id: int,
    request: Request,
    mark_read: bool = Query(False, description="读取后是否标记为已读（默认 false，方便无痕读取）"),
    include_html: bool = Query(True, description="是否包含原始 HTML"),
    db: Session = Depends(get_db)
):
    """Read full email content and extracted metadata for an external AI Agent."""
    user = require_current_user(request, db)
    accessible_ids = set(get_user_accessible_mailbox_ids(db, user))
    m = db.query(Mail).filter(Mail.id == mail_id, Mail.is_deleted == False).first()
    if not m and is_user_admin(user):
        sync_maildir_to_db(db, force=False, sync_external=False)
        m = db.query(Mail).filter(Mail.id == mail_id, Mail.is_deleted == False).first()
    if not m or m.mailbox_id not in accessible_ids:
        raise HTTPException(status_code=404, detail="Mail not found")
    _check_agent_policy(
        request, target_address=m.mailbox.address if m.mailbox else "",
        is_triage=mark_read and _is_csrf_safe_get_mutation(request),
    )

    if mark_read and _is_csrf_safe_get_mutation(request) and not m.is_read:
        m.is_read = True
        db.commit()

    return serialize_agent_mail(m, include_body=True, include_html=include_html)

class AgentMailSummaryPayload(BaseModel):
    mail_id: Optional[int] = None
    summary: Optional[str] = Field(None, description="可选：由外部 Agent 写入的邮件摘要")
    category: Optional[str] = Field(None, description="可选：由外部 Agent 写入的邮件分类")
    action_items: Optional[List[str]] = Field(None, description="可选：由外部 Agent 写入的待办事项")
    tags: Optional[List[str]] = Field(None, description="可选：更新邮件标签")
    mark_read: Optional[bool] = Field(None, description="可选：是否标记为已读")

@app.post("/api/agent/mails/{mail_id}/summary", tags=["Agent Harness API"])
def agent_read_or_write_mail_summary(
    mail_id: int,
    request: Request,
    payload: Optional[AgentMailSummaryPayload] = None,
    db: Session = Depends(get_db)
):
    """
    Endpoint for external AI Agents to read a mail's full clean content for summarization,
    or persist a generated summary/category/tags back onto the mail record.
    """
    user = require_current_user(request, db)
    accessible_ids = set(get_user_accessible_mailbox_ids(db, user))
    m = db.query(Mail).filter(Mail.id == mail_id, Mail.is_deleted == False).first()
    if not m or m.mailbox_id not in accessible_ids:
        raise HTTPException(status_code=404, detail="Mail not found")
    # Even an empty JSON object may update existing ai_summary.updated_at.
    _check_agent_policy(
        request, target_address=m.mailbox.address if m.mailbox else "",
        is_triage=payload is not None,
    )

    safe_body, mime_mismatch = resolve_safe_mail_text(m.body_html, m.body_text)
    codes = extract_verification_codes(m.subject, safe_body)
    vis_links = extract_visible_links(m.body_html, fallback_text=safe_body, limit=20)
    links = prioritize_agent_links(m.subject, safe_body, "", all_links=vis_links)

    if payload:
        summary_obj = dict(m.ai_summary or {})
        if payload.summary is not None:
            summary_obj["summary"] = strip_invisible_chars(payload.summary).strip()[:2000]
        if payload.category is not None:
            summary_obj["category"] = strip_invisible_chars(payload.category).strip()[:64]
        if payload.action_items is not None:
            summary_obj["action_items"] = [strip_invisible_chars(str(x)).strip()[:300] for x in payload.action_items[:30]]
        if summary_obj:
            summary_obj["updated_at"] = format_utc_iso(datetime.now(timezone.utc))
            m.ai_summary = summary_obj
        if payload.tags is not None:
            m.tags = [strip_invisible_chars(str(t)).strip()[:32] for t in payload.tags[:15] if strip_invisible_chars(str(t)).strip()]
        if payload.mark_read is not None:
            m.is_read = payload.mark_read
        db.commit()

    return {
        "status": "success",
        "mail_id": m.id,
        "mailbox_address": m.mailbox.address if m.mailbox else "",
        "sender": strip_invisible_chars(m.sender or ""),
        "recipient": strip_invisible_chars(m.recipient or ""),
        "subject": strip_invisible_chars(m.subject or ""),
        "created_at": format_utc_iso(m.created_at),
        "mime_body_mismatch": mime_mismatch,
        "body_text": safe_body,
        "verification_codes": codes,
        "links": links,
        "has_attachments": m.has_attachments,
        "attachments": enrich_mail_attachments(m.id, m.attachments),
        "tags": m.tags,
        "ai_summary": m.ai_summary
    }

@app.post("/api/agent/summarize", tags=["Agent Harness API"])
def agent_summarize_endpoint(payload: AgentMailSummaryPayload, request: Request, db: Session = Depends(get_db)):
    """Backwards-compatible endpoint returning structured email content for external AI summarization."""
    if not payload.mail_id:
        raise HTTPException(status_code=400, detail="mail_id is required")
    return agent_read_or_write_mail_summary(payload.mail_id, request, payload, db)

class AgentSendMailPayload(BaseModel):
    from_address: Optional[str] = Field(None, description="发件邮箱地址，如 admin@example.com")
    mailbox_id: Optional[int] = Field(None, description="或者直接指定发件 mailbox_id")
    identity_id: Optional[str] = Field(None, description="或者指定发件身份 ID（smtp:mailbox:{id} / oauth2:{id}）；oauth2 通道尚未实现，返回 501")
    sender_name: Optional[str] = Field(None, description="可选发件人显示名称")
    to: str = Field(..., description="收件人邮箱地址")
    subject: str = Field(..., description="邮件主题")
    text: Optional[str] = Field("", description="纯文本正文")
    html: Optional[str] = Field("", description="可选 HTML 正文")
    attachments: Optional[List[OutboundAttachmentInput]] = Field(None, description="可选附件列表（Base64）")
    auto_create_mailbox: bool = Field(True, description="若发件邮箱不存在，是否在同一域名下自动创建")

@app.post("/api/agent/send", tags=["Agent Harness API"])
def agent_send_mail(payload: AgentSendMailPayload, request: Request, db: Session = Depends(get_db)):
    """Send an email directly from an Agent harness using `from_address` or `mailbox_id`."""
    user = require_current_user(request, db)
    adm = is_user_admin(user)
    if not adm and not get_admin_cap(user=user).get("can_send", True):
        raise HTTPException(status_code=403, detail="管理员未开启您的发信权限")
    pol = _check_agent_policy(request, is_send=True)
    mailbox = None
    if payload.identity_id:
        identity = resolve_identity(db, user, payload.identity_id, owned_mailbox_filter(user))
        if not identity:
            raise HTTPException(status_code=404, detail="Identity not found")
        _check_agent_policy(request, target_address=identity.address, is_send=True)
        # oauth2 身份在此以 501 明确拒绝，绝不降级到其他身份发出。
        sent = deliver_via_identity(
            db,
            identity,
            recipient_addr=payload.to,
            subject=payload.subject,
            body_text=payload.text or "",
            body_html=payload.html or "",
            attachments=payload.attachments,
            sender_name=payload.sender_name,
        )
        return {
            "status": "success",
            "mail_id": sent.id,
            "from": identity.address,
            "identity_id": identity.identity_id,
            "channel_type": identity.channel_type,
            "to": sent.recipient,
            "subject": sent.subject,
            "has_attachments": sent.has_attachments,
            "attachments": enrich_mail_attachments(sent.id, sent.attachments),
            "created_at": format_utc_iso(sent.created_at)
        }
    if payload.mailbox_id:
        mailbox = db.query(Mailbox).filter(Mailbox.id == payload.mailbox_id, owned_mailbox_filter(user)).first()
    elif payload.from_address:
        addr = payload.from_address.strip().lower()
        if "@" not in addr:
            pfx = validate_mailbox_prefix(addr)
            default_dom = db.query(Domain).filter(Domain.is_external == False).first() or db.query(Domain).first()
            dom_name = default_dom.name if default_dom else "example.com"
            addr = f"{pfx}@{dom_name}"
        else:
            raw_pfx, raw_dom = addr.split("@", 1)
            pfx = validate_mailbox_prefix(raw_pfx)
            dom_name = validate_domain_name(raw_dom)
            addr = f"{pfx}@{dom_name}"
        _check_agent_policy(request, target_address=addr, is_send=True)
        mailbox = db.query(Mailbox).filter(Mailbox.address == addr, owned_mailbox_filter(user)).first()
        if not mailbox:
            # 该地址只有 oauth2 身份、没有邮箱：明确报通道未实现，
            # 绝不 auto_create 一个本地邮箱静默降级发出。
            oauth_row = find_oauth2_identity_by_address(db, user.id, addr)
            if oauth_row:
                raise HTTPException(
                    status_code=501,
                    detail=str(ChannelNotImplementedError(oauth_row.channel_type, addr)),
                )
        if not mailbox and payload.auto_create_mailbox and adm:
            # Do not collide with another user's existing mailbox
            other_mb = db.query(Mailbox.id).filter(Mailbox.address == addr).first()
            if not other_mb:
                _check_agent_policy(request, target_address=addr, is_send=True, is_provision=True)
                dom = db.query(Domain).filter(Domain.name == dom_name).first()
                if dom and not getattr(dom, "is_external", False):
                    mailbox = Mailbox(
                        domain_id=dom.id,
                        owner_id=user.id,
                        prefix=pfx,
                        address=addr,
                        name=pfx,
                        role="bot"
                    )
                    db.add(mailbox)
                    db.flush()
                    try:
                        provision_system_mailbox(dom.name, pfx, strict=True)
                    except SystemProvisioningError as exc:
                        db.rollback()
                        deprovision_system_mailbox(dom.name, pfx, strict=False)
                        raise HTTPException(status_code=500, detail=f"自动开通发件邮箱失败: {exc}")
                    db.commit()
                    db.refresh(mailbox)
    else:
        mb_q = db.query(Mailbox).filter(owned_mailbox_filter(user))
        if pol and pol.get("allowed_addresses"):
            mb_q = mb_q.filter(Mailbox.address.in_(pol["allowed_addresses"]))
        mailbox = mb_q.filter(Mailbox.is_default == True).first() or mb_q.first()

    if not mailbox:
        raise HTTPException(status_code=404, detail="未找到可用的发件邮箱")
    _check_agent_policy(request, target_address=mailbox.address, is_send=True)

    sent = deliver_and_record_outbound_mail(
        db=db,
        mailbox=mailbox,
        recipient_addr=payload.to,
        subject=payload.subject,
        body_text=payload.text or "",
        body_html=payload.html or "",
        attachments=payload.attachments,
        sender_name=payload.sender_name,
    )
    return {
        "status": "success",
        "mail_id": sent.id,
        "from": mailbox.address,
        "to": sent.recipient,
        "subject": sent.subject,
        "has_attachments": sent.has_attachments,
        "attachments": enrich_mail_attachments(sent.id, sent.attachments),
        "created_at": format_utc_iso(sent.created_at)
    }

class AgentReplyMailPayload(BaseModel):
    mail_id: int = Field(..., description="要回复的原邮件 ID")
    text: str = Field(..., description="回复纯文本内容")
    html: Optional[str] = Field("", description="可选 HTML 回复内容")
    subject: Optional[str] = Field(None, description="可选自定义回复主题（默认自动加 Re:）")
    attachments: Optional[List[OutboundAttachmentInput]] = Field(None, description="可选回复附件列表（Base64）")

@app.post("/api/agent/reply", tags=["Agent Harness API"])
def agent_reply_mail(payload: AgentReplyMailPayload, request: Request, db: Session = Depends(get_db)):
    """Reply to an existing email by mail_id from an external AI Agent."""
    user = require_current_user(request, db)
    if not is_user_admin(user) and not get_admin_cap(user=user).get("can_send", True):
        raise HTTPException(status_code=403, detail="管理员未开启您的发信权限")
    _check_agent_policy(request, is_send=True)
    accessible_ids = set(get_user_accessible_mailbox_ids(db, user))
    orig = db.query(Mail).filter(Mail.id == payload.mail_id, Mail.is_deleted == False).first()
    if not orig or orig.mailbox_id not in accessible_ids:
        raise HTTPException(status_code=404, detail="Original mail not found")

    mailbox = orig.mailbox or db.query(Mailbox).filter(Mailbox.id == orig.mailbox_id).first()
    if not mailbox:
        raise HTTPException(status_code=404, detail="Mailbox for original mail not found")
    _check_agent_policy(request, target_address=mailbox.address, is_send=True)

    reply_to_addr = parseaddr(orig.sender)[1] or orig.sender
    subj = payload.subject or (orig.subject if orig.subject.lower().startswith("re:") else f"Re: {orig.subject}")

    sent = deliver_and_record_outbound_mail(
        db=db,
        mailbox=mailbox,
        recipient_addr=reply_to_addr,
        subject=subj,
        body_text=payload.text,
        body_html=payload.html or "",
        attachments=payload.attachments,
    )
    return {
        "status": "success",
        "reply_mail_id": sent.id,
        "in_reply_to": orig.id,
        "from": mailbox.address,
        "to": sent.recipient,
        "subject": sent.subject,
        "has_attachments": sent.has_attachments,
        "attachments": enrich_mail_attachments(sent.id, sent.attachments),
        "created_at": format_utc_iso(sent.created_at)
    }

@app.get("/api/agent/mailboxes", tags=["Agent Harness API"])
def agent_list_mailboxes(request: Request, db: Session = Depends(get_db)):
    """List accessible mailboxes, ownable/granted local domains, sync status, and unread counts for AI Agents."""
    user = require_current_user(request, db)
    adm = is_user_admin(user)
    pol = _check_agent_policy(request)
    eff_allowed = _effective_agent_allowed_addrs(db, user, pol)
    if eff_allowed is None or len(eff_allowed) > 0:
        sync_maildir_to_db(
            db,
            force=False,
            sync_external=False,
            allowed_addresses=eff_allowed,
        )
    grants = get_user_temp_grants(db, user)
    if adm:
        dom_rows = db.query(Domain).filter(Domain.is_external == False).order_by(Domain.id.asc()).all()
        if pol and pol.get("allowed_addresses"):
            allowed_doms = {a.split("@", 1)[1] for a in pol["allowed_addresses"] if "@" in a}
            local_domains = [d.name for d in dom_rows if d.name.lower() in allowed_doms]
        else:
            local_domains = [d.name for d in dom_rows]
    else:
        local_domains = [g["domain_name"] for g in grants]

    q = db.query(Mailbox).filter(owned_mailbox_filter(user))
    if pol and pol.get("allowed_addresses"):
        q = q.filter(Mailbox.address.in_(pol["allowed_addresses"]))
    mbs = q.all()
    items = []
    for m in mbs:
        unread = db.query(Mail).filter(
            Mail.mailbox_id == m.id,
            Mail.is_read == False,
            Mail.is_deleted == False,
            Mail.folder == "inbox"
        ).count()
        items.append({
            "id": m.id,
            "address": m.address,
            "prefix": m.prefix,
            "domain": m.domain.name if m.domain else "",
            "name": m.name,
            "role": m.role,
            "is_vip": m.is_vip,
            "is_temp": bool(getattr(m, "is_temp", False)),
            "expires_at": format_utc_iso(m.expires_at) if getattr(m, "expires_at", None) else None,
            "is_external": bool(m.is_external),
            "provider": m.provider or "local",
            "sync_status": m.sync_status or "ok",
            "last_synced_at": format_utc_iso(m.last_synced_at) if m.last_synced_at else None,
            "unread_count": unread,
            "created_at": format_utc_iso(m.created_at)
        })
    return {"local_domains": local_domains, "temp_grants": grants if not adm else [], "total": len(items), "items": items}

class AgentMailboxCreatePayload(BaseModel):
    address: Optional[str] = Field(None, description="完整邮箱地址，如 bot1@example.com")
    prefix: Optional[str] = Field(None, description="邮箱前缀，如 bot1")
    domain: Optional[str] = Field(None, description="所属域名，默认使用主域名")
    name: Optional[str] = Field(None, description="备注名称")
    role: Optional[str] = Field("bot", description="角色类型：bot | personal | admin | alert | billing | disposable")
    ttl_hours: Optional[int] = Field(None, ge=1, le=8760, description="临时邮箱有效期（小时）")

@app.post("/api/agent/mailboxes", tags=["Agent Harness API"])
def agent_create_mailbox(payload: AgentMailboxCreatePayload, request: Request, db: Session = Depends(get_db)):
    """One-call mailbox provisioning for AI Agents (non-admins are strictly restricted to TTL temp mailboxes)."""
    user = require_current_user(request, db)
    pol = _check_agent_policy(request, is_provision=True)
    if not is_user_admin(user):
        req_pfx = None
        req_dom = (payload.domain or "").strip().lower() or None
        if payload.address and "@" in payload.address:
            req_pfx, req_dom = payload.address.strip().lower().split("@", 1)
        elif payload.prefix or payload.address:
            req_pfx = (payload.prefix or payload.address or "").strip().lower() or None
        try:
            mb = create_temp_mailbox_for_user(
                db,
                user=user,
                domain_name=req_dom,
                requested_prefix=req_pfx,
                name=payload.name,
                ttl_hours=payload.ttl_hours,
                allowed_addresses=(pol.get("allowed_addresses") if pol else None),
                provision_fn=provision_system_mailbox,
                deprovision_fn=deprovision_system_mailbox,
                validate_prefix_fn=validate_mailbox_prefix,
                validate_domain_fn=validate_domain_name,
                provision_error_cls=SystemProvisioningError,
            )
        except HTTPException:
            raise
        except Exception as exc:
            raise _map_temp_error(exc) from exc
        return {
            "status": "created",
            "id": mb.id,
            "address": mb.address,
            "name": mb.name,
            "role": mb.role,
            "is_temp": True,
            "expires_at": format_utc_iso(mb.expires_at) if mb.expires_at else None,
        }

    if payload.address and "@" in payload.address:
        raw_pfx, raw_dom = payload.address.strip().lower().split("@", 1)
        pfx = validate_mailbox_prefix(raw_pfx)
        dom_name = validate_domain_name(raw_dom)
    else:
        raw_pfx = (payload.prefix or payload.address or "").strip().lower()
        if not raw_pfx:
            raise HTTPException(status_code=400, detail="请提供 address 或 prefix")
        pfx = validate_mailbox_prefix(raw_pfx)
        raw_dom = (payload.domain or "").strip().lower()
        dom_name = validate_domain_name(raw_dom) if raw_dom else ""

    if getattr(request.state, "auth_type", "") == "api_key" and pfx in STANDARD_DOMAIN_ALIASES:
        raise HTTPException(status_code=400, detail=f"系统保留前缀 {pfx} 不允许通过 Agent 自动开通")

    if dom_name:
        domain = db.query(Domain).filter(Domain.name == dom_name).first()
    else:
        domain = db.query(Domain).filter(Domain.is_external == False).first()

    if not domain:
        raise HTTPException(status_code=404, detail="Domain not found")
    if getattr(domain, "is_external", False):
        raise HTTPException(status_code=400, detail="外部互联域名不支持直接开通本地系统邮箱")

    full_address = f"{pfx}@{domain.name}"
    _check_agent_policy(request, target_address=full_address, is_provision=True)
    existing = db.query(Mailbox).filter(Mailbox.address == full_address).first()
    if existing:
        if existing.owner_id is not None and existing.owner_id != user.id:
            raise HTTPException(status_code=409, detail="该邮箱地址已归属其他成员")
        if not existing.is_external:
            try:
                provision_system_mailbox(domain.name, pfx, strict=True)
            except SystemProvisioningError as exc:
                raise HTTPException(status_code=500, detail=f"系统邮箱开通修复失败: {exc}")
        return {
            "status": "exists",
            "id": existing.id,
            "address": existing.address,
            "name": existing.name,
            "role": existing.role
        }

    mb = Mailbox(
        domain_id=domain.id,
        owner_id=user.id,
        prefix=pfx,
        address=full_address,
        name=payload.name or pfx,
        role=payload.role or "bot",
        is_default=False
    )
    db.add(mb)
    db.flush()

    lbl_ai = (
        db.query(MailboxLabel)
        .filter(owned_user_id_filter(MailboxLabel.user_id, user), MailboxLabel.name.in_(["自动化", "AI Agent 自动化"]))
        .order_by(MailboxLabel.id.asc())
        .first()
    )
    if lbl_ai:
        db.add(MailboxLabelMapping(mailbox_id=mb.id, label_id=lbl_ai.id))
        db.flush()

    try:
        provision_system_mailbox(domain.name, pfx, strict=True)
    except SystemProvisioningError as exc:
        db.rollback()
        deprovision_system_mailbox(domain.name, pfx, strict=False)
        raise HTTPException(status_code=500, detail=f"系统邮箱底层开通失败: {exc}")

    db.commit()
    db.refresh(mb)

    return {
        "status": "created",
        "id": mb.id,
        "address": mb.address,
        "name": mb.name,
        "role": mb.role
    }


class AgentTriagePayload(BaseModel):
    mail_ids: List[int] = Field(..., min_length=1, max_length=50, description="待整理的邮件 ID 列表 (1..50)")
    is_read: Optional[bool] = Field(None, description="标记为已读/未读")
    is_starred: Optional[bool] = Field(None, description="标记/取消星标")
    folder: Optional[str] = Field(None, description="目标文件夹：inbox | archive | trash（禁止永久删除）")
    tags: Optional[List[str]] = Field(None, description="邮件标签列表")
    summary: Optional[str] = Field(None, description="可选 AI 摘要")
    category: Optional[str] = Field(None, description="可选分类")


@app.post("/api/agent/triage", tags=["Agent Harness API"])
def agent_triage_mails(payload: AgentTriagePayload, request: Request, db: Session = Depends(get_db)):
    """Batch non-destructive mail triage (read/star/inbox/archive/trash/tags/summary; never permanent delete)."""
    t0 = time.perf_counter()
    user = require_current_user(request, db)
    pol = _check_agent_policy(request, is_triage=True)
    uid = user.id
    try:
        res = execute_triage_mails(
            db,
            pol,
            mail_ids=payload.mail_ids,
            is_read=payload.is_read,
            is_starred=payload.is_starred,
            folder=payload.folder,
            tags=payload.tags,
            summary=payload.summary,
            category=payload.category,
            owner_user_id=user.id,
            owner_is_admin=is_user_admin(user),
        )
        write_agent_audit_log(
            action="rest_triage_mails",
            status="ok",
            transport="rest",
            user_id=uid,
            mail_ids=res["mail_ids"],
            latency_ms=(time.perf_counter() - t0) * 1000,
            meta={"updated_count": res["updated_count"], "folder": payload.folder},
        )
        return res
    except PermissionError as exc:
        write_agent_audit_log(
            action="rest_triage_mails",
            status="error",
            policy_decision="deny",
            transport="rest",
            user_id=uid,
            latency_ms=(time.perf_counter() - t0) * 1000,
            error_code="PermissionError",
        )
        raise HTTPException(status_code=403, detail=str(exc))
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


class AgentDraftCreatePayload(BaseModel):
    to: str = Field(..., description="收件人邮箱地址")
    subject: str = Field(..., description="草稿主题")
    text: str = Field(..., description="草稿纯文本内容")
    from_address: Optional[str] = Field(None, description="可选发件邮箱地址")
    reply_to_mail_id: Optional[int] = Field(None, description="可选关联回复的原邮件 ID")


@app.post("/api/agent/drafts", tags=["Agent Harness API"])
def agent_create_draft(payload: AgentDraftCreatePayload, request: Request, db: Session = Depends(get_db)):
    """Persist a draft email in `folder='drafts'` for human review & sending in Web UI (zero SMTP egress)."""
    t0 = time.perf_counter()
    user = require_current_user(request, db)
    pol = _check_agent_policy(request, target_address=payload.from_address, is_triage=True)
    uid = user.id
    try:
        res = execute_create_draft(
            db,
            pol,
            to=payload.to,
            subject=payload.subject,
            text=payload.text,
            from_address=payload.from_address,
            reply_to_mail_id=payload.reply_to_mail_id,
            owner_user_id=user.id,
            owner_is_admin=is_user_admin(user),
        )
        write_agent_audit_log(
            action="rest_create_draft",
            status="ok",
            transport="rest",
            user_id=uid,
            target_mailbox=res["from_address"],
            mail_ids=[res["draft_mail_id"]],
            latency_ms=(time.perf_counter() - t0) * 1000,
            meta={"in_reply_to": res["in_reply_to"]},
        )
        return res
    except PermissionError as exc:
        write_agent_audit_log(
            action="rest_create_draft",
            status="error",
            policy_decision="deny",
            transport="rest",
            user_id=uid,
            target_mailbox=payload.from_address,
            latency_ms=(time.perf_counter() - t0) * 1000,
            error_code="PermissionError",
        )
        raise HTTPException(status_code=403, detail=str(exc))
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

register_multi_user_routes(
    app,
    get_db_dep=get_db,
    provision_fn=provision_system_mailbox,
    deprovision_fn=deprovision_system_mailbox,
    cleanup_cache_fn=_cleanup_mail_cache_files,
    validate_prefix_fn=validate_mailbox_prefix,
    validate_domain_fn=validate_domain_name,
    format_utc_iso_fn=format_utc_iso,
    escape_like_fn=_escape_like,
    provision_error_cls=SystemProvisioningError,
)

# ----------------- SERVE FRONTEND WORKSPACES (V2 / APPLE / EDITORIAL) -----------------
@app.get("/", include_in_schema=False)
def redirect_root_to_active_edition(request: Request):
    edition, _ = get_active_ui_prefs(user_id=get_current_user_id(request))
    return RedirectResponse(url=f"/{edition}/", status_code=302)


showcase_html_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ui_showcase.html")
if os.path.isfile(showcase_html_path):
    @app.get("/ui", include_in_schema=False)
    @app.get("/ui/", include_in_schema=False)
    def serve_ui_showcase():
        return FileResponse(showcase_html_path)


def mount_spa_edition(url_prefix: str, dist_dir: str):
    """Mount a standalone Vite SPA build at /<url_prefix>."""
    if not os.path.exists(dist_dir):
        return
    real_dist = os.path.realpath(dist_dir)
    norm_dist = os.path.normcase(real_dist)

    ed_assets = os.path.join(real_dist, "assets")
    if os.path.exists(ed_assets):
        app.mount(f"/{url_prefix}/assets", StaticFiles(directory=ed_assets), name=f"{url_prefix}_assets")

    def _redirect_slash(_prefix: str = url_prefix):
        return RedirectResponse(url=f"/{_prefix}/", status_code=302)

    def _serve_root(_root: str = real_dist):
        return FileResponse(os.path.join(_root, "index.html"), headers={"Cache-Control": "no-cache"})

    def _serve_sub(sub_path: str, _root: str = real_dist, _norm_root: str = norm_dist):
        raw_rel = sub_path.lstrip("/\\")
        if "\x00" in raw_rel or os.path.isabs(raw_rel) or ":" in raw_rel.split("/", 1)[0].split("\\", 1)[0]:
            raise HTTPException(status_code=404, detail="Not found")
        candidate = os.path.realpath(os.path.join(_root, raw_rel))
        norm_cand = os.path.normcase(candidate)
        if os.path.commonpath([_norm_root, norm_cand]) != _norm_root:
            raise HTTPException(status_code=404, detail="Not found")
        if os.path.isfile(candidate):
            return FileResponse(candidate)
        return FileResponse(os.path.join(_root, "index.html"), headers={"Cache-Control": "no-cache"})

    app.add_api_route(f"/{url_prefix}", _redirect_slash, methods=["GET"], include_in_schema=False)
    app.add_api_route(f"/{url_prefix}/", _serve_root, methods=["GET"], include_in_schema=False)
    app.add_api_route(f"/{url_prefix}/{{sub_path:path}}", _serve_sub, methods=["GET"], include_in_schema=False)


PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
mount_spa_edition("v2", os.path.join(PROJECT_ROOT, "frontend-v2", "dist"))
mount_spa_edition("apple", os.path.join(PROJECT_ROOT, "frontend-apple", "dist"))
mount_spa_edition("editorial", os.path.join(PROJECT_ROOT, "frontend-editorial", "dist"))

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="127.0.0.1", port=8000, reload=True)
