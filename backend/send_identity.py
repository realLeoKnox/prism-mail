"""发件身份通道抽象（send identity channels）。

身份 = 发件地址 + 通道类型 + 凭据引用：

- ``smtp``：由现有 Mailbox 派生（外部邮箱天然对应一个 smtp 身份，本地
  邮箱经本地 Postfix 亦属此通道）。凭据引用就是 mailbox 本身
  （``smtp_host`` / ``auth_password``），不复制、不落新表，避免回填与
  配置漂移；mailbox 改配置/删除，身份随之变化。
- ``oauth2_graph`` / ``oauth2_gmail``：第三方 OAuth2 身份（Outlook /
  Gmail），纯发件（收件靠转发聚合 + 收件人域分类），落 ``send_identities``
  表。**发送实现尚未落地**：通道 ``send`` 一律抛
  :class:`ChannelNotImplementedError`，API 层映射为 501。绝不假装能用，
  绝不静默降级到其他身份/通道发出。

三条发信路径（Web ``POST /api/mails``、Agent ``POST /api/agent/send``、
MCP ``send_mail``）最终都汇聚到 ``main.deliver_and_record_outbound_mail``；
该函数把实际投递步骤经 :func:`dispatch_send` 交给身份所属通道执行，
身份入口（按 identity_id 发信）同样经此分发。SMTP 通道的投递实现由
调用方注入（main 里现有的外部 SMTP / 本地 Postfix 逻辑，行为不变），
本模块只负责身份解析与通道分发，不碰网络、不碰凭据明文。
"""
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Optional

from database import Mailbox, SendIdentity

CHANNEL_SMTP = "smtp"
CHANNEL_OAUTH2_GRAPH = "oauth2_graph"
CHANNEL_OAUTH2_GMAIL = "oauth2_gmail"
OAUTH2_CHANNELS = (CHANNEL_OAUTH2_GRAPH, CHANNEL_OAUTH2_GMAIL)
ALL_CHANNELS = (CHANNEL_SMTP,) + OAUTH2_CHANNELS

# 通道 -> 默认 provider（POST 创建占位时未显式给出 provider 则取此值）
CHANNEL_DEFAULT_PROVIDER = {
    CHANNEL_OAUTH2_GRAPH: "microsoft",
    CHANNEL_OAUTH2_GMAIL: "google",
}

OAUTH2_NOT_IMPLEMENTED_DETAIL = "OAuth2 通道尚未实现"


class ChannelNotImplementedError(NotImplementedError):
    """该身份的发件通道尚未实现。调用方必须显式报错，不得改走其他身份。"""

    def __init__(self, channel_type: str, address: str = ""):
        self.channel_type = channel_type
        self.address = address
        detail = f"{OAUTH2_NOT_IMPLEMENTED_DETAIL}（{channel_type}）"
        if address:
            detail += f"：暂不能以 {address} 发信"
        super().__init__(detail)


@dataclass
class ResolvedIdentity:
    """解析后的发件身份视图（smtp 派生自 Mailbox，oauth2 来自 SendIdentity 行）。"""

    identity_id: str  # "smtp:mailbox:{mailbox_id}" | "oauth2:{row_id}"
    address: str
    display_name: str
    channel_type: str
    provider: str
    source: str  # "mailbox" | "oauth2"
    available: bool
    unavailable_reason: str = ""
    mailbox_id: Optional[int] = None
    is_external: bool = False
    has_credentials: bool = False
    scopes: str = ""
    token_expires_at: Optional[datetime] = None
    mailbox: Optional[Mailbox] = None
    row: Optional[SendIdentity] = None

    def serialize(self) -> Dict[str, Any]:
        """API 形状：只含元数据，永不含密码/token/密文。"""
        return {
            "id": self.identity_id,
            "address": self.address,
            "display_name": self.display_name,
            "channel_type": self.channel_type,
            "provider": self.provider,
            "source": self.source,
            "mailbox_id": self.mailbox_id,
            "is_external": self.is_external,
            "available": self.available,
            "unavailable_reason": self.unavailable_reason or None,
            "has_credentials": self.has_credentials,
            "scopes": self.scopes or None,
            "token_expires_at": (
                self.token_expires_at.replace(tzinfo=timezone.utc).isoformat().replace("+00:00", "Z")
                if self.token_expires_at else None
            ),
        }


def identity_for_mailbox(mailbox: Mailbox) -> ResolvedIdentity:
    """Mailbox -> smtp 身份。外部邮箱需配齐 SMTP 主机+凭据才算可用；
    本地邮箱经本地 Postfix 投递，恒可用。临时邮箱过期则不可用。"""
    is_external = bool(mailbox.is_external)
    has_credentials = bool(mailbox.smtp_host and mailbox.get_auth_password()) if is_external else False
    available = True
    reason = ""
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    if getattr(mailbox, "is_temp", False) and mailbox.expires_at and mailbox.expires_at <= now:
        available = False
        reason = "临时邮箱已过期"
    elif is_external and not has_credentials:
        available = False
        reason = "外部邮箱未配置 SMTP 发信服务"
    return ResolvedIdentity(
        identity_id=f"smtp:mailbox:{mailbox.id}",
        address=mailbox.address,
        display_name=mailbox.name or "",
        channel_type=CHANNEL_SMTP,
        provider=mailbox.provider or "local",
        source="mailbox",
        available=available,
        unavailable_reason=reason,
        mailbox_id=mailbox.id,
        is_external=is_external,
        has_credentials=has_credentials,
        mailbox=mailbox,
    )


def identity_for_row(row: SendIdentity) -> ResolvedIdentity:
    """SendIdentity 行 -> oauth2 身份。通道未实现，恒不可用（即使已有令牌）。"""
    if not row.is_enabled:
        reason = "身份已禁用"
    else:
        reason = OAUTH2_NOT_IMPLEMENTED_DETAIL
    return ResolvedIdentity(
        identity_id=f"oauth2:{row.id}",
        address=row.address,
        display_name=row.display_name or "",
        channel_type=row.channel_type,
        provider=row.provider or CHANNEL_DEFAULT_PROVIDER.get(row.channel_type, ""),
        source="oauth2",
        available=False,
        unavailable_reason=reason,
        mailbox_id=row.mailbox_id,
        is_external=True,
        has_credentials=row.has_credentials,
        scopes=row.scopes or "",
        token_expires_at=row.token_expires_at,
        row=row,
    )


def list_identities(db, user, mailbox_filter) -> List[ResolvedIdentity]:
    """列出用户全部发件身份：smtp（派生自其邮箱，默认箱优先）+ oauth2（本人行）。

    mailbox_filter 为调用方按现有权限模型构造的过滤表达式
    （auth_portal.owned_mailbox_filter）；oauth2 行严格本人可见，
    管理员也不代看/代发他人的 OAuth2 身份。
    """
    mailboxes = (
        db.query(Mailbox)
        .filter(mailbox_filter)
        .order_by(Mailbox.is_default.desc(), Mailbox.sort_order.asc(), Mailbox.id.asc())
        .all()
    )
    rows = (
        db.query(SendIdentity)
        .filter(SendIdentity.user_id == user.id)
        .order_by(SendIdentity.id.asc())
        .all()
    )
    return [identity_for_mailbox(m) for m in mailboxes] + [identity_for_row(r) for r in rows]


def resolve_identity(db, user, identity_id: str, mailbox_filter) -> Optional[ResolvedIdentity]:
    """按 identity_id 解析身份（带归属校验）；格式错误/不存在/不属于该用户返回 None。"""
    raw = (identity_id or "").strip()
    if raw.startswith("smtp:mailbox:"):
        tail = raw[len("smtp:mailbox:"):]
        if not tail.isdigit():
            return None
        mailbox = db.query(Mailbox).filter(Mailbox.id == int(tail), mailbox_filter).first()
        return identity_for_mailbox(mailbox) if mailbox else None
    if raw.startswith("oauth2:"):
        tail = raw[len("oauth2:"):]
        if not tail.isdigit():
            return None
        row = (
            db.query(SendIdentity)
            .filter(SendIdentity.id == int(tail), SendIdentity.user_id == user.id)
            .first()
        )
        return identity_for_row(row) if row else None
    return None


def find_oauth2_identity_by_address(db, user_id: int, address: str) -> Optional[SendIdentity]:
    """按发件地址查本人的 oauth2 身份行（防静默降级守卫用）。"""
    addr = (address or "").strip().lower()
    if not addr:
        return None
    return (
        db.query(SendIdentity)
        .filter(
            SendIdentity.user_id == user_id,
            SendIdentity.address == addr,
            SendIdentity.channel_type.in_(OAUTH2_CHANNELS),
        )
        .order_by(SendIdentity.id.asc())
        .first()
    )


# ----------------- 通道分发 -----------------

class SmtpChannel:
    """SMTP 通道：投递实现由调用方注入（main 现有外部 SMTP / 本地 Postfix 路径）。"""

    channel_type = CHANNEL_SMTP

    def send(self, identity: ResolvedIdentity, smtp_transport: Callable[[], Any]) -> Any:
        return smtp_transport()


class _OAuth2Channel:
    """OAuth2 通道占位：接口与数据结构先行，发送实现未落地，明确抛错。"""

    channel_type = ""

    def send(self, identity: ResolvedIdentity, smtp_transport: Callable[[], Any] = None) -> Any:
        # 绝不调用 smtp_transport 降级发出，也不记录已发送。
        raise ChannelNotImplementedError(self.channel_type, identity.address)


class OAuth2GraphChannel(_OAuth2Channel):
    channel_type = CHANNEL_OAUTH2_GRAPH


class OAuth2GmailChannel(_OAuth2Channel):
    channel_type = CHANNEL_OAUTH2_GMAIL


_CHANNELS = {
    CHANNEL_SMTP: SmtpChannel(),
    CHANNEL_OAUTH2_GRAPH: OAuth2GraphChannel(),
    CHANNEL_OAUTH2_GMAIL: OAuth2GmailChannel(),
}


def get_channel(channel_type: str):
    channel = _CHANNELS.get((channel_type or "").strip())
    if channel is None:
        raise ChannelNotImplementedError(channel_type or "unknown")
    return channel


def dispatch_send(identity: ResolvedIdentity, smtp_transport: Callable[[], Any]) -> Any:
    """按身份通道分发一次投递。smtp 走注入的原路径；oauth2 抛
    ChannelNotImplementedError 且保证 smtp_transport 不被调用。"""
    return get_channel(identity.channel_type).send(identity, smtp_transport)
