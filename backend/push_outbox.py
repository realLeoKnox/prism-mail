"""多渠道新邮件推送（outbox 模式）。

设计要点（语义决策，改动前先读）：

- 入队与入库同事务：``enqueue_push_for_mail`` 由两条入库路径（外部 IMAP
  同步、本地 Maildir）在邮件 flush 后、commit 前调用，一封邮件 × 一个已
  配置渠道写一行 ``push_outbox``。入队内部用 savepoint 隔离，推送侧任何
  失败只降级为「不推」，绝不回滚邮件入库。
- 渠道未配置不写行：默认全关，配了哪个渠道才为哪个渠道写行。理由是避免
  未启用时表无谓膨胀；代价是之后开启渠道不补推开启前的邮件——这与「只推
  新近邮件」的防洪语义一致（开启前的邮件按新鲜度窗口本就不该补推）。
- 规则在入队时判定、payload 入队时冻结：之后改规则不影响已入队行
  （pending 生命周期短；手动重试 failed 用原 payload）。worker 只复查
  「渠道现在是否仍配置」，凭据取当前 env（轮换 token 不影响待发队列）。
- 只推新近邮件：``is_backfill`` 片（IMAP backfill 模式 / hybrid 的
  backfill 切片）一律不推；且 received_at 与 created_at 取较早者须在
  新鲜度窗口内（默认 60 分钟）。取较早者是为了挡住「旧邮件被重新导入/
  复制进 Maildir 导致 mtime/INTERNALDATE 变新」的回填洪水；代价是转发
  延迟超过窗口的邮件不推（验证码多半也已过期）。
- 规则优先级：静默（域/标签）是绝对否决，连验证码邮件也压；验证码标签
  邮件绕过允许域白名单必推（验证码常来自任意域且时效强），但不绕过静默、
  不绕过新鲜度/backfill 过滤。允许域为空 = 全部域可推。
- 内容最小化：只带发件人、主题、收件人地址/域、时间；不带正文。验证码
  邮件只标注「含验证码」，且主题/发件人里形似验证码的数字串会被打码，
  避免主题本身夹带验证码。
- 发送失败指数退避，状态全在 DB，进程重启后 worker 捞到期 pending 继续
  （at-least-once：发送成功但落库前崩溃会重发一条，通知场景可接受）。
  last_error 只记脱敏信息（HTTP 状态码/异常类型），绝不记含 token 的 URL。
"""
import json
import logging
import os
import re
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import quote, urlsplit

import httpx
from sqlalchemy import func, or_

from database import PushOutbox, SessionLocal, User

logger = logging.getLogger("prism_mail.push")

CHANNELS = ("telegram", "ntfy", "bark", "webhook")
CODE_TAG = "验证码"
# 垃圾箱邮件默认静默（Maildir .Junk 入库打此标签）；env 静默标签是在此之上追加。
DEFAULT_SILENT_TAGS = ("垃圾箱",)
_FUTURE_SKEW = timedelta(minutes=5)
_CODE_LIKE_RE = re.compile(r"\b\d{3}[- ]\d{3}\b|\b\d{4,8}\b")
_NTFY_TOPIC_RE = re.compile(r"^[A-Za-z0-9_-]{1,128}$")


def _utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _env(name: str) -> str:
    return (os.environ.get(name, "") or "").strip()


def _env_bool(name: str, default: bool) -> bool:
    raw = _env(name).lower()
    if not raw:
        return default
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    return default


def _env_float(name: str, default: float, lo: float, hi: float) -> float:
    raw = _env(name)
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        return default
    return max(lo, min(hi, value))


def _env_int(name: str, default: int, lo: int, hi: int) -> int:
    return int(_env_float(name, float(default), float(lo), float(hi)))


def _parse_domain_list(raw: str) -> List[str]:
    domains: List[str] = []
    for part in re.split(r"[,\s;]+", raw or ""):
        domain = part.strip().lower().lstrip("@").rstrip(".")
        if domain and domain not in domains:
            domains.append(domain)
    return domains


def _parse_tag_list(raw: str) -> List[str]:
    tags: List[str] = []
    for part in (raw or "").split(","):
        tag = part.strip()
        if tag and tag not in tags:
            tags.append(tag)
    return tags


def _domain_matches(domain: str, patterns: List[str]) -> bool:
    """精确匹配或子域匹配：patterns 含 example.com 时 a.example.com 也命中。"""
    domain = (domain or "").strip().lower().rstrip(".")
    if not domain:
        return False
    return any(domain == p or domain.endswith("." + p) for p in patterns)


def _valid_http_base(url: str) -> bool:
    try:
        parsed = urlsplit(url)
    except Exception:
        return False
    return parsed.scheme in ("http", "https") and bool(parsed.netloc)


@dataclass
class ChannelConfig:
    name: str
    configured: bool = False
    # 配了一部分但不完整/不合法（如只有 token 没 chat_id）：状态 API 暴露此标记帮排查，不含值。
    partial: bool = False
    settings: Dict[str, Any] = field(default_factory=dict)


@dataclass
class PushConfig:
    enabled: bool
    channels: Dict[str, ChannelConfig]
    allowed_domains: List[str]
    silent_domains: List[str]
    silent_tags: List[str]
    fresh_window_minutes: float
    max_attempts: int
    retry_base_seconds: float
    retry_max_seconds: float
    poll_seconds: float
    http_timeout_seconds: float
    claim_lease_seconds: float

    @property
    def configured_channels(self) -> List[str]:
        if not self.enabled:
            return []
        return [name for name in CHANNELS if self.channels[name].configured]


def _telegram_config() -> ChannelConfig:
    token = _env("PRISM_PUSH_TELEGRAM_BOT_TOKEN")
    chat_id = _env("PRISM_PUSH_TELEGRAM_CHAT_ID")
    api_base = _env("PRISM_PUSH_TELEGRAM_API_BASE") or "https://api.telegram.org"
    api_base = api_base.rstrip("/")
    cfg = ChannelConfig(name="telegram")
    if token and chat_id and _valid_http_base(api_base):
        cfg.configured = True
        cfg.settings = {"bot_token": token, "chat_id": chat_id, "api_base": api_base}
    elif token or chat_id or _env("PRISM_PUSH_TELEGRAM_API_BASE"):
        cfg.partial = True
    return cfg


def _ntfy_config() -> ChannelConfig:
    topic = _env("PRISM_PUSH_NTFY_TOPIC").lstrip("/")
    server = (_env("PRISM_PUSH_NTFY_SERVER") or "https://ntfy.sh").rstrip("/")
    token = _env("PRISM_PUSH_NTFY_TOKEN")
    cfg = ChannelConfig(name="ntfy")
    if topic and _NTFY_TOPIC_RE.match(topic) and _valid_http_base(server):
        cfg.configured = True
        cfg.settings = {"topic": topic, "server": server, "token": token}
    elif topic or token or _env("PRISM_PUSH_NTFY_SERVER"):
        cfg.partial = True
    return cfg


def _bark_config() -> ChannelConfig:
    key = _env("PRISM_PUSH_BARK_KEY")
    server = (_env("PRISM_PUSH_BARK_SERVER") or "https://api.day.app").rstrip("/")
    cfg = ChannelConfig(name="bark")
    if key and "/" not in key and not any(ch.isspace() for ch in key) and _valid_http_base(server):
        cfg.configured = True
        cfg.settings = {"key": key, "server": server}
    elif key or _env("PRISM_PUSH_BARK_SERVER"):
        cfg.partial = True
    return cfg


def _webhook_config() -> ChannelConfig:
    url = _env("PRISM_PUSH_WEBHOOK_URL")
    headers_raw = _env("PRISM_PUSH_WEBHOOK_HEADERS")
    headers: Dict[str, str] = {}
    headers_ok = True
    if headers_raw:
        try:
            parsed = json.loads(headers_raw)
            if not isinstance(parsed, dict) or not all(
                isinstance(k, str) and isinstance(v, str) for k, v in parsed.items()
            ):
                headers_ok = False
            else:
                headers = parsed
        except Exception:
            headers_ok = False
    cfg = ChannelConfig(name="webhook")
    if url and _valid_http_base(url) and headers_ok:
        cfg.configured = True
        cfg.settings = {"url": url, "headers": headers}
    elif url or headers_raw:
        cfg.partial = True
    return cfg


def load_push_config() -> PushConfig:
    """每次调用都重读 env：改配置/轮换凭据无需重启进程（worker 每轮重读）。"""
    silent_tags = list(DEFAULT_SILENT_TAGS)
    for tag in _parse_tag_list(_env("PRISM_PUSH_SILENT_TAGS")):
        if tag not in silent_tags:
            silent_tags.append(tag)
    return PushConfig(
        enabled=_env_bool("PRISM_PUSH_ENABLED", True),
        channels={
            "telegram": _telegram_config(),
            "ntfy": _ntfy_config(),
            "bark": _bark_config(),
            "webhook": _webhook_config(),
        },
        allowed_domains=_parse_domain_list(_env("PRISM_PUSH_ALLOWED_DOMAINS")),
        silent_domains=_parse_domain_list(_env("PRISM_PUSH_SILENT_DOMAINS")),
        silent_tags=silent_tags,
        fresh_window_minutes=_env_float("PRISM_PUSH_FRESH_WINDOW_MINUTES", 60.0, 0.0, 10080.0),
        max_attempts=_env_int("PRISM_PUSH_MAX_ATTEMPTS", 8, 1, 50),
        retry_base_seconds=_env_float("PRISM_PUSH_RETRY_BASE_SECONDS", 30.0, 1.0, 86400.0),
        retry_max_seconds=_env_float("PRISM_PUSH_RETRY_MAX_SECONDS", 3600.0, 1.0, 604800.0),
        poll_seconds=_env_float("PRISM_PUSH_POLL_SECONDS", 10.0, 1.0, 300.0),
        http_timeout_seconds=_env_float("PRISM_PUSH_HTTP_TIMEOUT_SECONDS", 10.0, 1.0, 30.0),
        # 认领租约必须盖住单次 HTTP 发送，否则并发执行者会重复认领同一行。
        claim_lease_seconds=max(
            _env_float("PRISM_PUSH_CLAIM_LEASE_SECONDS", 120.0, 10.0, 3600.0),
            _env_float("PRISM_PUSH_HTTP_TIMEOUT_SECONDS", 10.0, 1.0, 30.0) + 5.0,
        ),
    )


# ----------------- 入队（与入库同事务） -----------------

def _mail_tags(mail: Any) -> List[str]:
    try:
        tags = mail.tags
    except Exception:
        return []
    return [str(t) for t in tags] if isinstance(tags, list) else []


def _as_utc_naive(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is not None:
        return dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def _is_fresh(mail: Any, config: PushConfig, now: datetime) -> bool:
    stamps = [
        ts for ts in (_as_utc_naive(mail.received_at), _as_utc_naive(mail.created_at))
        if ts is not None
    ]
    # 取较早者：Date 头与服务器接收时间都须新近，挡回填/重导入洪水（见模块说明）。
    ts = min(stamps) if stamps else now
    if ts > now + _FUTURE_SKEW:
        return False
    return ts >= now - timedelta(minutes=config.fresh_window_minutes)


def _truncate(value: Any, limit: int) -> str:
    text = str(value or "").strip()
    return text if len(text) <= limit else text[: limit - 1] + "…"


def build_push_payload(mail: Any, has_code: bool) -> Dict[str, Any]:
    sender = _truncate(mail.sender, 200)
    subject = _truncate(mail.subject, 200) or "(无主题)"
    if has_code:
        # 主题/发件人可能夹带验证码本身（如 "Your code is 123456"），打码后再推。
        sender = _CODE_LIKE_RE.sub("***", sender)
        subject = _CODE_LIKE_RE.sub("***", subject)
    recipient_address = (getattr(mail, "recipient_address", "") or "").strip().lower()
    recipient_domain = (getattr(mail, "recipient_domain", "") or "").strip().lower()
    if recipient_address and not recipient_domain and "@" in recipient_address:
        recipient_domain = recipient_address.rsplit("@", 1)[1]
    received = _as_utc_naive(mail.received_at) or _as_utc_naive(mail.created_at) or _utcnow()
    received_iso = received.isoformat() + "Z"
    title = f"新邮件（含验证码）：{subject}" if has_code else f"新邮件：{subject}"
    recipient_display = recipient_address or _truncate(mail.recipient, 255)
    lines = [
        "新邮件（含验证码）" if has_code else "新邮件",
        f"发件人：{sender}",
        f"主题：{subject}",
        f"收件人：{recipient_display}" + (f"（域：{recipient_domain}）" if recipient_domain else ""),
        f"时间：{received_iso}",
    ]
    return {
        "mail_id": mail.id,
        "sender": sender,
        "subject": subject,
        "recipient_address": recipient_address,
        "recipient_domain": recipient_domain,
        "received_at": received_iso,
        "has_verification_code": bool(has_code),
        "title": title,
        "text": "\n".join(lines),
    }


def enqueue_push_for_mail(
    db: Any,
    mail: Any,
    *,
    is_backfill: bool = False,
    now: Optional[datetime] = None,
) -> int:
    """为一封刚入库的邮件写 outbox 行，返回新增行数。

    前置条件：mail 已 add 到 db（本函数会 flush 拿到 id）。与调用方的入库
    处于同一事务，commit 由调用方负责。任何失败都只返回 0 并记日志，
    绝不抛出——推送不能拖垮邮件入库。
    """
    try:
        config = load_push_config()
        channels = config.configured_channels
        if not channels or is_backfill:
            return 0
        if (getattr(mail, "folder", "inbox") or "inbox") != "inbox":
            return 0
        if getattr(mail, "is_deleted", False):
            return 0
        # 渠道是部署级配置（env），只推管理员/无主邮箱的邮件：成员邮箱的
        # 发件人/主题不应泄漏到运维者的推送渠道（管理员 API 本就看不到
        # 成员邮件，推送不能成为隔离旁路）。
        mailbox = getattr(mail, "mailbox", None)
        owner_id = getattr(mailbox, "owner_id", None) if mailbox is not None else None
        if owner_id:
            owner = db.get(User, owner_id)
            if owner is not None and (owner.role or "").strip().lower() != "admin":
                return 0

        tags = _mail_tags(mail)
        if any(tag in config.silent_tags for tag in tags):
            return 0
        recipient_address = (getattr(mail, "recipient_address", "") or "").strip().lower()
        domain = (getattr(mail, "recipient_domain", "") or "").strip().lower()
        if not domain and "@" in recipient_address:
            domain = recipient_address.rsplit("@", 1)[1]
        if _domain_matches(domain, config.silent_domains):
            return 0
        has_code = CODE_TAG in tags
        if config.allowed_domains and not has_code and not _domain_matches(
            domain, config.allowed_domains
        ):
            return 0
        if not _is_fresh(mail, config, now or _utcnow()):
            return 0

        if getattr(mail, "id", None) is None:
            db.flush()
        if getattr(mail, "id", None) is None:
            return 0

        payload = build_push_payload(mail, has_code)
        payload_json = json.dumps(payload, ensure_ascii=False)
        dedup_keys = {name: f"mail:{mail.id}:{name}" for name in channels}
        added = 0
        # savepoint 隔离：dedup 冲突/写失败只回滚 outbox 部分，邮件照常入库。
        with db.begin_nested():
            existing = {
                row[0]
                for row in db.query(PushOutbox.dedup_key)
                .filter(PushOutbox.dedup_key.in_(list(dedup_keys.values())))
                .all()
            }
            for name in channels:
                if dedup_keys[name] in existing:
                    continue
                db.add(PushOutbox(
                    mail_id=mail.id,
                    channel=name,
                    dedup_key=dedup_keys[name],
                    status="pending",
                    attempts=0,
                    next_retry_at=None,
                    last_error="",
                    payload_json=payload_json,
                ))
                added += 1
            db.flush()
        return added
    except Exception as exc:  # 推送降级，入库优先
        logger.warning("push enqueue skipped for mail id=%s: %s",
                       getattr(mail, "id", None), type(exc).__name__)
        return 0


# ----------------- 渠道发送 -----------------

class PushSendError(Exception):
    """消息必须已脱敏（只含状态码等），会原样写入 last_error。"""


def _post(url: str, *, timeout: float, json_body: Any = None,
          headers: Optional[Dict[str, str]] = None) -> None:
    response = httpx.post(url, json=json_body, headers=headers or {}, timeout=timeout)
    if not (200 <= response.status_code < 300):
        raise PushSendError(f"HTTP {response.status_code}")


def _send_telegram(cfg: ChannelConfig, payload: Dict[str, Any], timeout: float) -> None:
    chat_id = cfg.settings["chat_id"]
    if re.fullmatch(r"-?\d+", chat_id):
        chat_id = int(chat_id)
    _post(
        f"{cfg.settings['api_base']}/bot{cfg.settings['bot_token']}/sendMessage",
        timeout=timeout,
        json_body={
            "chat_id": chat_id,
            "text": payload.get("text", ""),
            "disable_web_page_preview": True,
        },
    )


def _send_ntfy(cfg: ChannelConfig, payload: Dict[str, Any], timeout: float) -> None:
    headers = {}
    if cfg.settings.get("token"):
        headers["Authorization"] = f"Bearer {cfg.settings['token']}"
    # JSON 发布方式：标题可含中文（走 header 会受 latin-1 限制）。
    _post(
        cfg.settings["server"] + "/",
        timeout=timeout,
        headers=headers,
        json_body={
            "topic": cfg.settings["topic"],
            "title": payload.get("title", "新邮件"),
            "message": payload.get("text", ""),
        },
    )


def _send_bark(cfg: ChannelConfig, payload: Dict[str, Any], timeout: float) -> None:
    _post(
        f"{cfg.settings['server']}/{quote(cfg.settings['key'], safe='')}",
        timeout=timeout,
        json_body={
            "title": payload.get("title", "新邮件"),
            "body": payload.get("text", ""),
            "group": "PrismMail",
        },
    )


def _send_webhook(cfg: ChannelConfig, payload: Dict[str, Any], timeout: float) -> None:
    _post(
        cfg.settings["url"],
        timeout=timeout,
        headers=dict(cfg.settings.get("headers") or {}),
        json_body={"event": "mail.received", **payload},
    )


_SENDERS = {
    "telegram": _send_telegram,
    "ntfy": _send_ntfy,
    "bark": _send_bark,
    "webhook": _send_webhook,
}


# ----------------- 分发 worker -----------------

_process_lock = threading.Lock()


def _retry_delay(config: PushConfig, attempts: int) -> float:
    return min(
        config.retry_base_seconds * (2 ** max(0, attempts - 1)),
        config.retry_max_seconds,
    )


def _update_row(session_factory: Any, row_id: int, **changes: Any) -> None:
    with session_factory() as db:
        db.query(PushOutbox).filter(PushOutbox.id == row_id).update(
            changes, synchronize_session=False
        )
        db.commit()


def _process_one(
    session_factory: Any, row_id: int, config: PushConfig, now: datetime
) -> str:
    """认领并发送一行，返回 outcome: sent|retry|failed|skipped。"""
    # 原子认领：把 next_retry_at 推到租约到期，多进程/手动触发并发时只有
    # 一个执行者能认领；崩溃后租约到期自动可重发（at-least-once）。
    with session_factory() as db:
        row = db.get(PushOutbox, row_id)
        if row is None or row.status != "pending":
            return "skipped"
        channel, payload_json, attempts = row.channel, row.payload_json, int(row.attempts or 0)
        claimed = (
            db.query(PushOutbox)
            .filter(
                PushOutbox.id == row_id,
                PushOutbox.status == "pending",
                or_(PushOutbox.next_retry_at.is_(None), PushOutbox.next_retry_at <= now),
            )
            .update(
                {
                    PushOutbox.next_retry_at: now + timedelta(seconds=config.claim_lease_seconds),
                    PushOutbox.updated_at: now,
                },
                synchronize_session=False,
            )
        )
        db.commit()
        if claimed != 1:
            return "skipped"

    channel_cfg = config.channels.get(channel)
    if not config.enabled or channel_cfg is None or not channel_cfg.configured:
        # 渠道在入队后被移除/禁用：不烧 attempts，延后复查，等重新配置。
        _update_row(
            session_factory, row_id,
            next_retry_at=now + timedelta(seconds=300),
            last_error="channel not configured",
            updated_at=now,
        )
        return "skipped"

    try:
        payload = json.loads(payload_json) if payload_json else {}
        if not isinstance(payload, dict):
            raise ValueError("payload not an object")
    except Exception:
        _update_row(
            session_factory, row_id,
            status="failed", attempts=attempts + 1,
            next_retry_at=None, last_error="invalid payload", updated_at=now,
        )
        return "failed"

    error = ""
    try:
        _SENDERS[channel](channel_cfg, payload, config.http_timeout_seconds)
    except PushSendError as exc:
        error = str(exc)[:200]
    except Exception as exc:
        # httpx 异常文本可能含带 token 的 URL，只记类型名。
        error = type(exc).__name__

    new_attempts = attempts + 1
    if not error:
        _update_row(
            session_factory, row_id,
            status="sent", attempts=new_attempts, next_retry_at=None,
            last_error="", sent_at=now, updated_at=now,
        )
        return "sent"
    if new_attempts >= config.max_attempts:
        _update_row(
            session_factory, row_id,
            status="failed", attempts=new_attempts, next_retry_at=None,
            last_error=error, updated_at=now,
        )
        return "failed"
    _update_row(
        session_factory, row_id,
        status="pending", attempts=new_attempts,
        next_retry_at=now + timedelta(seconds=_retry_delay(config, new_attempts)),
        last_error=error, updated_at=now,
    )
    return "retry"


def process_push_outbox_once(
    now: Optional[datetime] = None,
    limit: int = 50,
    session_factory: Any = None,
) -> Dict[str, int]:
    """捞到期 pending 行逐个发送。进程内互斥；可安全重复调用。"""
    counts = {"sent": 0, "retry": 0, "failed": 0, "skipped": 0}
    if not _process_lock.acquire(blocking=False):
        counts["skipped"] += 1
        return counts
    try:
        config = load_push_config()
        if not config.enabled:
            return counts
        factory = session_factory or SessionLocal
        due_at = now or _utcnow()
        with factory() as db:
            row_ids = [
                row[0]
                for row in db.query(PushOutbox.id)
                .filter(
                    PushOutbox.status == "pending",
                    or_(PushOutbox.next_retry_at.is_(None), PushOutbox.next_retry_at <= due_at),
                )
                .order_by(PushOutbox.id.asc())
                .limit(max(1, int(limit)))
                .all()
            ]
        for row_id in row_ids:
            try:
                outcome = _process_one(factory, row_id, config, now or _utcnow())
            except Exception as exc:
                logger.warning("push outbox row %s processing error: %s",
                               row_id, type(exc).__name__)
                outcome = "skipped"
            counts[outcome] = counts.get(outcome, 0) + 1
        return counts
    finally:
        _process_lock.release()


def push_worker_loop() -> None:
    """守护循环：启动先捞一轮（重启恢复），之后按 poll 间隔轮询。

    每轮重查禁用开关与配置：PRISM_DISABLE_BACKGROUND_SYNC=1（测试）或
    PRISM_PUSH_DISABLE_WORKER=1 时只睡不发。
    """
    while True:
        try:
            if (
                _env("PRISM_DISABLE_BACKGROUND_SYNC") != "1"
                and _env("PRISM_PUSH_DISABLE_WORKER") != "1"
            ):
                process_push_outbox_once()
        except Exception as exc:
            logger.warning("push worker loop error: %s", type(exc).__name__)
        time.sleep(load_push_config().poll_seconds)


# ----------------- 状态 / 手动重试（API 层复用） -----------------

def push_status(db: Any) -> Dict[str, Any]:
    """渠道配置状态 + outbox 计数。绝不包含 token/key/topic/URL 等值。"""
    config = load_push_config()
    counts = {"pending": 0, "sent": 0, "failed": 0}
    for status, count in (
        db.query(PushOutbox.status, func.count(PushOutbox.id))
        .group_by(PushOutbox.status)
        .all()
    ):
        if status in counts:
            counts[status] = int(count or 0)
    return {
        "enabled": config.enabled,
        "channels": {
            name: {
                "configured": config.channels[name].configured,
                "partial": config.channels[name].partial,
            }
            for name in CHANNELS
        },
        "rules": {
            "allowed_domains": config.allowed_domains,
            "silent_domains": config.silent_domains,
            "silent_tags": config.silent_tags,
            "fresh_window_minutes": config.fresh_window_minutes,
            "code_bypasses_allowed_domains": True,
            "silent_vetoes_code": True,
        },
        "outbox": {**counts, "total": sum(counts.values())},
    }


def retry_failed_push(
    db: Any, ids: Optional[List[int]] = None, now: Optional[datetime] = None
) -> int:
    """把 failed 行重置为 pending（attempts 清零、立即可发），返回重置行数。

    只重置状态不直接发送，worker 下一轮捞取；worker 被禁用时行保持 pending。
    """
    query = db.query(PushOutbox).filter(PushOutbox.status == "failed")
    if ids:
        query = query.filter(PushOutbox.id.in_([int(i) for i in ids]))
    reset = query.update(
        {
            PushOutbox.status: "pending",
            PushOutbox.attempts: 0,
            PushOutbox.next_retry_at: None,
            PushOutbox.last_error: "",
            PushOutbox.updated_at: now or _utcnow(),
        },
        synchronize_session=False,
    )
    db.commit()
    return int(reset or 0)
