"""Tests for the multi-channel push outbox (Telegram/ntfy/Bark/webhook).

Covers same-transaction enqueue + dedup, fresh-window/backfill filtering on
both ingestion paths (external IMAP hybrid/backfill slices + local Maildir),
rule semantics (allowed domains / silent veto / verification-code bypass),
worker send/backoff/max-attempts with mocked httpx (no real network),
error sanitization, restart recovery, status/retry API, and migration.
"""
import json
import os
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import format_datetime
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, func, text

import test_security_and_api as fixtures

main = fixtures.main
database = fixtures.database
auth_portal = fixtures.auth_portal

import push_outbox  # noqa: E402

FAKE_TOKEN = "fake-bot-token-DO-NOT-LEAK"
FAKE_CHAT_ID = "424242"

_PUSH_ENV_VARS = [
    "PRISM_PUSH_ENABLED",
    "PRISM_PUSH_TELEGRAM_BOT_TOKEN",
    "PRISM_PUSH_TELEGRAM_CHAT_ID",
    "PRISM_PUSH_TELEGRAM_API_BASE",
    "PRISM_PUSH_NTFY_SERVER",
    "PRISM_PUSH_NTFY_TOPIC",
    "PRISM_PUSH_NTFY_TOKEN",
    "PRISM_PUSH_BARK_SERVER",
    "PRISM_PUSH_BARK_KEY",
    "PRISM_PUSH_WEBHOOK_URL",
    "PRISM_PUSH_WEBHOOK_HEADERS",
    "PRISM_PUSH_ALLOWED_DOMAINS",
    "PRISM_PUSH_SILENT_DOMAINS",
    "PRISM_PUSH_SILENT_TAGS",
    "PRISM_PUSH_FRESH_WINDOW_MINUTES",
    "PRISM_PUSH_MAX_ATTEMPTS",
    "PRISM_PUSH_RETRY_BASE_SECONDS",
    "PRISM_PUSH_RETRY_MAX_SECONDS",
    "PRISM_PUSH_POLL_SECONDS",
    "PRISM_PUSH_HTTP_TIMEOUT_SECONDS",
    "PRISM_PUSH_CLAIM_LEASE_SECONDS",
    "PRISM_PUSH_DISABLE_WORKER",
]


@pytest.fixture(autouse=True)
def _push_isolation(monkeypatch):
    for name in _PUSH_ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    # 防止已启动的后台 worker 线程在测试期间抢发（每轮重查此开关）。
    monkeypatch.setenv("PRISM_DISABLE_BACKGROUND_SYNC", "1")
    with database.SessionLocal() as db:
        snapshot = {
            model: (db.query(func.max(model.id)).scalar() or 0)
            for model in (database.PushOutbox, database.Mail,
                          database.Mailbox, database.Domain)
        }
    yield
    with database.SessionLocal() as db:
        for model in (database.PushOutbox, database.Mail):
            db.query(model).filter(model.id > snapshot[model]).delete(
                synchronize_session=False
            )
        new_mb_ids = [
            row[0] for row in db.query(database.Mailbox.id)
            .filter(database.Mailbox.id > snapshot[database.Mailbox]).all()
        ]
        if new_mb_ids:
            db.query(database.MailboxLabelMapping).filter(
                database.MailboxLabelMapping.mailbox_id.in_(new_mb_ids)
            ).delete(synchronize_session=False)
            db.query(database.Mailbox).filter(
                database.Mailbox.id.in_(new_mb_ids)
            ).delete(synchronize_session=False)
        db.query(database.Domain).filter(
            database.Domain.id > snapshot[database.Domain]
        ).delete(synchronize_session=False)
        db.commit()


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _configure_telegram(monkeypatch):
    monkeypatch.setenv("PRISM_PUSH_TELEGRAM_BOT_TOKEN", FAKE_TOKEN)
    monkeypatch.setenv("PRISM_PUSH_TELEGRAM_CHAT_ID", FAKE_CHAT_ID)


def _make_mailbox(address: str, external: bool = False, owner_id=None) -> int:
    domain_name = address.split("@", 1)[1]
    with database.SessionLocal() as db:
        domain = db.query(database.Domain).filter_by(name=domain_name).first()
        if domain is None:
            domain = database.Domain(name=domain_name, is_external=external)
            db.add(domain)
            db.commit()
        mb = database.Mailbox(
            domain_id=domain.id,
            owner_id=owner_id,
            prefix=address.split("@", 1)[0],
            address=address,
            name=address,
            is_external=external,
            provider="gmail" if external else "local",
            imap_host="imap.gmail.com" if external else "",
            imap_port=993,
        )
        if external:
            mb.set_auth_password("fake-application-password")
        db.add(mb)
        db.commit()
        return mb.id


def _make_mail(mailbox_id: int, subject: str, **kwargs) -> int:
    tags = kwargs.pop("tags", [])
    now = _now()
    with database.SessionLocal() as db:
        mail = database.Mail(
            mailbox_id=mailbox_id,
            folder=kwargs.pop("folder", "inbox"),
            sender=kwargs.pop("sender", "sender@service.example"),
            recipient=kwargs.pop("recipient", "alias@aploa.example"),
            recipient_address=kwargs.pop("recipient_address", "alias@aploa.example"),
            recipient_domain=kwargs.pop("recipient_domain", "aploa.example"),
            subject=subject,
            body_text=kwargs.pop("body_text", "secret body text"),
            tags_json=json.dumps(tags, ensure_ascii=False),
            created_at=kwargs.pop("created_at", now),
            received_at=kwargs.pop("received_at", now),
            **kwargs,
        )
        db.add(mail)
        db.commit()
        return mail.id


def _enqueue(mail_id: int, **kwargs) -> int:
    with database.SessionLocal() as db:
        mail = db.get(database.Mail, mail_id)
        added = push_outbox.enqueue_push_for_mail(db, mail, **kwargs)
        db.commit()
        return added


def _outbox_rows(mail_id=None):
    with database.SessionLocal() as db:
        query = db.query(database.PushOutbox)
        if mail_id is not None:
            query = query.filter_by(mail_id=mail_id)
        rows = query.order_by(database.PushOutbox.id.asc()).all()
        for row in rows:
            db.expunge(row)
        return rows


class _FakeResponse:
    def __init__(self, status_code=200):
        self.status_code = status_code


def _mock_post(calls, status_code=200, side_effect=None):
    def fake_post(url, json=None, headers=None, timeout=None):
        calls.append({"url": url, "json": json, "headers": headers or {},
                      "timeout": timeout})
        if side_effect is not None:
            raise side_effect
        return _FakeResponse(status_code)
    return patch.object(push_outbox.httpx, "post", fake_post)


# ----------------- 入队：同事务 / dedup / 未配置 -----------------

def test_enqueue_same_transaction_and_dedup(monkeypatch):
    _configure_telegram(monkeypatch)
    monkeypatch.setenv("PRISM_PUSH_NTFY_TOPIC", "prism-test-topic")
    mb_id = _make_mailbox("hub@pushtx.example")

    # 同事务：enqueue 后 rollback，邮件与 outbox 一起消失。
    with database.SessionLocal() as db:
        mail = database.Mail(
            mailbox_id=mb_id, folder="inbox", sender="a@b.example",
            recipient="alias@aploa.example",
            recipient_address="alias@aploa.example",
            recipient_domain="aploa.example", subject="tx rollback mail",
            body_text="body", tags_json="[]",
            created_at=_now(), received_at=_now(),
        )
        db.add(mail)
        db.flush()
        mail_id = mail.id
        assert push_outbox.enqueue_push_for_mail(db, mail) == 2
        # dedup 幂等：重复入队不产生新行。
        assert push_outbox.enqueue_push_for_mail(db, mail) == 0
        db.rollback()
    with database.SessionLocal() as db:
        assert db.get(database.Mail, mail_id) is None
    assert _outbox_rows(mail_id) == []

    # 提交后：每渠道一行，pending，dedup_key 形如 mail:{id}:{channel}。
    mail_id = _make_mail(mb_id, "tx commit mail")
    assert _enqueue(mail_id) == 2
    assert _enqueue(mail_id) == 0
    rows = _outbox_rows(mail_id)
    assert [r.channel for r in rows] == ["telegram", "ntfy"]
    assert all(r.status == "pending" and r.attempts == 0 for r in rows)
    assert {r.dedup_key for r in rows} == {
        f"mail:{mail_id}:telegram", f"mail:{mail_id}:ntfy",
    }
    payload = rows[0].payload
    assert payload["subject"] == "tx commit mail"
    assert payload["recipient_address"] == "alias@aploa.example"
    assert "secret body text" not in rows[0].payload_json


def test_no_channel_configured_no_outbox(monkeypatch):
    mb_id = _make_mailbox("hub@pushnone.example")
    mail_id = _make_mail(mb_id, "no channel mail")
    assert _enqueue(mail_id) == 0  # 默认全关

    # 只配一半（token 无 chat_id）视为未配置，不写行。
    monkeypatch.setenv("PRISM_PUSH_TELEGRAM_BOT_TOKEN", FAKE_TOKEN)
    assert _enqueue(mail_id) == 0
    config = push_outbox.load_push_config()
    assert config.channels["telegram"].partial is True
    assert config.channels["telegram"].configured is False

    # 配全但总开关关：不写行。
    monkeypatch.setenv("PRISM_PUSH_TELEGRAM_CHAT_ID", FAKE_CHAT_ID)
    monkeypatch.setenv("PRISM_PUSH_ENABLED", "0")
    assert _enqueue(mail_id) == 0
    assert _outbox_rows(mail_id) == []


def test_enqueue_failure_never_breaks_ingestion(monkeypatch):
    _configure_telegram(monkeypatch)
    mb_id = _make_mailbox("hub@pushfail.example")
    with patch.object(push_outbox, "load_push_config",
                      side_effect=RuntimeError("boom")):
        with database.SessionLocal() as db:
            mail = database.Mail(
                mailbox_id=mb_id, folder="inbox", sender="a@b.example",
                recipient="alias@aploa.example", subject="degrade mail",
                body_text="body", tags_json="[]",
                created_at=_now(), received_at=_now(),
            )
            db.add(mail)
            db.flush()
            assert push_outbox.enqueue_push_for_mail(db, mail) == 0
            db.commit()
            mail_id = mail.id
    with database.SessionLocal() as db:
        assert db.get(database.Mail, mail_id) is not None


# ----------------- 新鲜度窗口 / backfill 过滤 -----------------

def test_historical_mail_not_pushed(monkeypatch):
    _configure_telegram(monkeypatch)
    mb_id = _make_mailbox("hub@pushhist.example")
    old = _now() - timedelta(hours=2)

    old_id = _make_mail(mb_id, "old mail", created_at=old, received_at=old)
    assert _enqueue(old_id) == 0

    # 重新导入的旧邮件：received 变新但 Date 头旧，取较早者挡住。
    reimport_id = _make_mail(mb_id, "reimported mail",
                             created_at=old, received_at=_now())
    assert _enqueue(reimport_id) == 0

    # backfill 片即使新鲜也不推。
    fresh_id = _make_mail(mb_id, "backfill slice mail")
    assert _enqueue(fresh_id, is_backfill=True) == 0

    # 窗口可 env 放宽到 3 小时后，2 小时前的邮件可推。
    monkeypatch.setenv("PRISM_PUSH_FRESH_WINDOW_MINUTES", "180")
    assert _enqueue(old_id) == 1
    assert len(_outbox_rows(old_id)) == 1


# ----------------- 规则语义 -----------------

def test_rules_allowed_silent_and_code_bypass(monkeypatch):
    _configure_telegram(monkeypatch)
    monkeypatch.setenv("PRISM_PUSH_ALLOWED_DOMAINS", "aploa.example")
    monkeypatch.setenv("PRISM_PUSH_SILENT_DOMAINS", "quiet.example")
    monkeypatch.setenv("PRISM_PUSH_SILENT_TAGS", "账单")
    mb_id = _make_mailbox("hub@pushrules.example")

    def mail(subject, domain, tags=None, folder="inbox"):
        return _make_mail(
            mb_id, subject, tags=tags or [], folder=folder,
            recipient=f"alias@{domain}", recipient_address=f"alias@{domain}",
            recipient_domain=domain,
        )

    assert _enqueue(mail("allowed domain", "aploa.example")) == 1
    assert _enqueue(mail("allowed subdomain", "catch.aploa.example")) == 1
    assert _enqueue(mail("other domain", "other.example")) == 0
    # 验证码绕过允许域白名单必推。
    assert _enqueue(mail("code other domain", "other.example",
                         tags=["验证码"])) == 1
    # 静默域绝对否决，连验证码也压。
    assert _enqueue(mail("code silent domain", "quiet.example",
                         tags=["验证码"])) == 0
    # 静默标签否决；垃圾箱标签默认静默。
    assert _enqueue(mail("silent tag", "aploa.example", tags=["账单"])) == 0
    assert _enqueue(mail("junk tag", "aploa.example", tags=["垃圾箱"])) == 0
    # 非 inbox 不推。
    assert _enqueue(mail("sent mail", "aploa.example", folder="sent")) == 0


def test_member_mailbox_mail_not_pushed(monkeypatch):
    # 渠道是部署级配置：成员邮箱邮件的发件人/主题不推给运维者。
    _configure_telegram(monkeypatch)
    with database.SessionLocal() as db:
        member = db.query(database.User).filter_by(username="push_member").first()
        if member is None:
            member = database.User(username="push_member", role="member")
            db.add(member)
            db.commit()
        member_id = member.id
        admin = auth_portal.get_primary_admin(db)
        admin_id = admin.id if admin else None
    member_mb = _make_mailbox("member@pushmember.example", owner_id=member_id)
    assert _enqueue(_make_mail(member_mb, "member private mail")) == 0
    if admin_id:
        admin_mb = _make_mailbox("admin@pushmember.example", owner_id=admin_id)
        assert _enqueue(_make_mail(admin_mb, "admin mail")) == 1


# ----------------- 入库路径集成：IMAP -----------------

def _fake_imap_class(messages, internaldate):
    """messages: {uid_str: raw_bytes}；internaldate: INTERNALDATE 字符串。"""
    class FakeIMAP:
        def __init__(self, *args, **kwargs):
            pass

        def login(self, *args):
            pass

        def _simple_command(self, *args):
            pass

        def select(self, *args, **kwargs):
            return ("OK", [b"1"])

        def response(self, code):
            return ("UIDVALIDITY", [b"555"])

        def uid(self, action, *args):
            if action == "search":
                return ("OK", [" ".join(messages.keys()).encode()])
            uid = args[0]
            header = f'{uid} (FLAGS () INTERNALDATE "{internaldate}")'.encode()
            return ("OK", [(header, messages[uid])])

        def logout(self):
            pass

    return FakeIMAP


def _imap_raw(subject, date_dt):
    eml = EmailMessage()
    eml["From"] = "noreply@service.example"
    eml["To"] = "Alias@Catch.PushImap.Example"
    eml["Subject"] = subject
    eml["Date"] = format_datetime(date_dt)
    eml.set_content("imap body")
    return eml.as_bytes()


def _sync_imap(mb_id, fake_cls, **kwargs):
    main._clear_ext_sync_backoff(mb_id)
    try:
        with patch.object(main, "validate_external_mail_endpoint",
                          return_value=["127.0.0.1"]), \
             patch.object(main, "SafeIMAP4_SSL", fake_cls):
            with database.SessionLocal() as db:
                mb = db.get(database.Mailbox, mb_id)
                return main.sync_single_external_mailbox(db, mb, **kwargs)
    finally:
        main._clear_ext_sync_backoff(mb_id)


def test_imap_hybrid_pushes_newest_slice_not_backfill_slice(monkeypatch):
    _configure_telegram(monkeypatch)
    mb_id = _make_mailbox("hub@pushimap.example", external=True)
    now_utc = datetime.now(timezone.utc)
    internal = now_utc.strftime("%d-%b-%Y %H:%M:%S +0000")
    messages = {
        str(uid): _imap_raw(f"imap hybrid uid{uid}", now_utc)
        for uid in (1, 2, 3, 4)
    }
    # cap=2、missing=4：newest 切片=[4]，backfill 切片=[1]。
    assert _sync_imap(mb_id, _fake_imap_class(messages, internal),
                      max_fetch=2, mode="hybrid") == 2
    with database.SessionLocal() as db:
        by_subject = {
            m.subject: m.id
            for m in db.query(database.Mail).filter_by(mailbox_id=mb_id).all()
        }
    assert set(by_subject) == {"imap hybrid uid4", "imap hybrid uid1"}
    assert len(_outbox_rows(by_subject["imap hybrid uid4"])) == 1
    assert _outbox_rows(by_subject["imap hybrid uid1"]) == []


def test_imap_backfill_mode_and_historical_not_pushed(monkeypatch):
    _configure_telegram(monkeypatch)
    now_utc = datetime.now(timezone.utc)
    internal_now = now_utc.strftime("%d-%b-%Y %H:%M:%S +0000")

    # backfill 模式：即使邮件新鲜也不推。
    mb_id = _make_mailbox("hub@pushbackfill.example", external=True)
    messages = {"1": _imap_raw("backfill fresh 1", now_utc),
                "2": _imap_raw("backfill fresh 2", now_utc)}
    assert _sync_imap(mb_id, _fake_imap_class(messages, internal_now),
                      max_fetch=10, mode="backfill") == 2
    assert _outbox_rows() == []

    # realtime 但历史邮件（Date 与 INTERNALDATE 都旧）：新鲜度窗口挡住。
    mb2_id = _make_mailbox("hub@pusholdimap.example", external=True)
    old_utc = now_utc - timedelta(days=3)
    internal_old = old_utc.strftime("%d-%b-%Y %H:%M:%S +0000")
    messages = {"1": _imap_raw("historical realtime", old_utc)}
    assert _sync_imap(mb2_id, _fake_imap_class(messages, internal_old),
                      max_fetch=10, mode="realtime") == 1
    assert _outbox_rows() == []


# ----------------- 入库路径集成：Maildir -----------------

def test_maildir_ingestion_enqueues_fresh_only(monkeypatch):
    _configure_telegram(monkeypatch)
    domain = "pushmail.example"
    hub = f"hub@{domain}"
    base = os.path.join(fixtures._VMAIL_DIR, domain, "hub", "Maildir")
    new_dir = os.path.join(base, "new")
    sent_dir = os.path.join(base, ".Sent", "cur")
    os.makedirs(new_dir, exist_ok=True)
    os.makedirs(sent_dir, exist_ok=True)
    now_utc = datetime.now(timezone.utc)
    old_utc = now_utc - timedelta(days=2)

    def write_msg(path, subject, date_dt, to="Alias@Catch.PushMail.Example"):
        eml = EmailMessage()
        eml["From"] = "noreply@service.example"
        eml["To"] = to
        eml["Subject"] = subject
        eml["Date"] = format_datetime(date_dt)
        eml["Message-ID"] = f"<{subject.replace(' ', '-')}@example.net>"
        eml.set_content("maildir body")
        with open(path, "wb") as fh:
            fh.write(eml.as_bytes())

    write_msg(os.path.join(new_dir, "push_fresh_1"), "maildir fresh push", now_utc)
    old_path = os.path.join(new_dir, "push_old_1")
    write_msg(old_path, "maildir old push", old_utc)
    old_ts = old_utc.timestamp()
    os.utime(old_path, (old_ts, old_ts))
    write_msg(os.path.join(sent_dir, "push_sent_1:2,S"),
              "maildir sent push", now_utc, to="friend@elsewhere.example")

    with database.SessionLocal() as db:
        main.sync_maildir_to_db(db, force=True, sync_external=False,
                                target_address=hub)
        mb = db.query(database.Mailbox).filter_by(address=hub).one()
        by_subject = {
            m.subject: m.id
            for m in db.query(database.Mail).filter_by(mailbox_id=mb.id).all()
        }
    assert len(_outbox_rows(by_subject["maildir fresh push"])) == 1
    assert _outbox_rows(by_subject["maildir old push"]) == []
    assert _outbox_rows(by_subject["maildir sent push"]) == []


# ----------------- worker 发送 -----------------

def test_worker_sends_all_channels_payload_minimal(monkeypatch):
    _configure_telegram(monkeypatch)
    monkeypatch.setenv("PRISM_PUSH_NTFY_TOPIC", "prism-test-topic")
    monkeypatch.setenv("PRISM_PUSH_BARK_KEY", "fake-bark-key")
    monkeypatch.setenv("PRISM_PUSH_WEBHOOK_URL", "https://hooks.example.com/push")
    monkeypatch.setenv("PRISM_PUSH_WEBHOOK_HEADERS",
                       json.dumps({"Authorization": "Bearer fake-hook-secret"}))
    mb_id = _make_mailbox("hub@pushall.example")
    mail_id = _make_mail(mb_id, "Your code is 123456", tags=["验证码"],
                         body_text="the code is 123456 in body")
    assert _enqueue(mail_id) == 4

    calls = []
    with _mock_post(calls, status_code=200):
        counts = push_outbox.process_push_outbox_once()
    assert counts == {"sent": 4, "retry": 0, "failed": 0, "skipped": 0}
    rows = _outbox_rows(mail_id)
    assert all(r.status == "sent" and r.attempts == 1 and r.sent_at for r in rows)
    assert all("123456" not in r.payload_json for r in rows)

    by_url = {c["url"]: c for c in calls}
    telegram = next(c for c in calls if "api.telegram.org" in c["url"])
    assert telegram["json"]["chat_id"] == int(FAKE_CHAT_ID)
    text_body = telegram["json"]["text"]
    assert "含验证码" in text_body
    assert "sender@service.example" in text_body
    assert "alias@aploa.example" in text_body
    assert "123456" not in text_body  # 主题夹带的码被打码
    assert "in body" not in text_body  # 不带正文

    ntfy = by_url["https://ntfy.sh/"]
    assert ntfy["json"]["topic"] == "prism-test-topic"
    assert "123456" not in ntfy["json"]["message"]

    bark = by_url["https://api.day.app/fake-bark-key"]
    assert "123456" not in bark["json"]["body"]

    webhook = by_url["https://hooks.example.com/push"]
    assert webhook["headers"]["Authorization"] == "Bearer fake-hook-secret"
    assert webhook["json"]["event"] == "mail.received"
    assert webhook["json"]["has_verification_code"] is True
    assert webhook["json"]["recipient_domain"] == "aploa.example"
    assert "body" not in webhook["json"]


def test_worker_failure_backoff_and_max_attempts(monkeypatch):
    _configure_telegram(monkeypatch)
    monkeypatch.setenv("PRISM_PUSH_RETRY_BASE_SECONDS", "30")
    monkeypatch.setenv("PRISM_PUSH_MAX_ATTEMPTS", "2")
    mb_id = _make_mailbox("hub@pushretry.example")
    mail_id = _make_mail(mb_id, "retry mail")
    assert _enqueue(mail_id) == 1
    t0 = _now()

    calls = []
    with _mock_post(calls, status_code=500):
        counts = push_outbox.process_push_outbox_once(now=t0)
        assert counts["retry"] == 1
        row = _outbox_rows(mail_id)[0]
        assert row.status == "pending" and row.attempts == 1
        assert row.last_error == "HTTP 500"
        assert row.next_retry_at == t0 + timedelta(seconds=30)

        # 未到期不重发。
        counts = push_outbox.process_push_outbox_once(now=t0 + timedelta(seconds=10))
        assert counts == {"sent": 0, "retry": 0, "failed": 0, "skipped": 0}
        assert len(calls) == 1

        # 到期再失败即达上限 → failed。
        counts = push_outbox.process_push_outbox_once(now=t0 + timedelta(seconds=31))
        assert counts["failed"] == 1
        row = _outbox_rows(mail_id)[0]
        assert row.status == "failed" and row.attempts == 2
        assert row.next_retry_at is None

    # 手动重试重置后可成功发送。
    with database.SessionLocal() as db:
        assert push_outbox.retry_failed_push(db, ids=[row.id]) == 1
    row = _outbox_rows(mail_id)[0]
    assert row.status == "pending" and row.attempts == 0 and row.last_error == ""
    calls = []
    with _mock_post(calls, status_code=200):
        assert push_outbox.process_push_outbox_once()["sent"] == 1
    assert _outbox_rows(mail_id)[0].status == "sent"


def test_worker_unconfigured_channel_deferred_and_error_sanitized(monkeypatch):
    _configure_telegram(monkeypatch)
    mb_id = _make_mailbox("hub@pushdefer.example")
    mail_id = _make_mail(mb_id, "defer mail")
    assert _enqueue(mail_id) == 1

    # 入队后渠道被移除：不烧 attempts，延后复查。
    monkeypatch.delenv("PRISM_PUSH_TELEGRAM_BOT_TOKEN")
    monkeypatch.delenv("PRISM_PUSH_TELEGRAM_CHAT_ID")
    calls = []
    with _mock_post(calls, status_code=200):
        counts = push_outbox.process_push_outbox_once()
    assert counts["skipped"] == 1 and calls == []
    row = _outbox_rows(mail_id)[0]
    assert row.status == "pending" and row.attempts == 0
    assert row.last_error == "channel not configured"
    assert row.next_retry_at > _now()

    # 重新配置后到期重试；httpx 异常文本含 token 也只记类型名。
    _configure_telegram(monkeypatch)
    with database.SessionLocal() as db:
        db.query(database.PushOutbox).filter_by(id=row.id).update(
            {database.PushOutbox.next_retry_at: None}
        )
        db.commit()
    request = httpx.Request("POST", f"https://api.telegram.org/bot{FAKE_TOKEN}/sendMessage")
    error = httpx.ConnectError(f"boom bot{FAKE_TOKEN}", request=request)
    calls = []
    with _mock_post(calls, side_effect=error):
        counts = push_outbox.process_push_outbox_once()
    assert counts["retry"] == 1
    row = _outbox_rows(mail_id)[0]
    assert row.last_error == "ConnectError"
    assert FAKE_TOKEN not in row.last_error


def test_worker_recovers_pending_after_restart(monkeypatch):
    # 状态全在 DB：预置一行「上个进程遗留」的到期 pending（已重试 3 次），
    # 新进程 worker 直接捞起发送，无需任何内存状态。
    _configure_telegram(monkeypatch)
    mb_id = _make_mailbox("hub@pushrecover.example")
    mail_id = _make_mail(mb_id, "recover mail")
    assert _enqueue(mail_id) == 1
    with database.SessionLocal() as db:
        db.query(database.PushOutbox).filter_by(mail_id=mail_id).update({
            database.PushOutbox.attempts: 3,
            database.PushOutbox.next_retry_at: _now() - timedelta(minutes=5),
            database.PushOutbox.last_error: "HTTP 503",
        })
        db.commit()
    calls = []
    with _mock_post(calls, status_code=200):
        assert push_outbox.process_push_outbox_once()["sent"] == 1
    row = _outbox_rows(mail_id)[0]
    assert row.status == "sent" and row.attempts == 4 and row.last_error == ""


def test_load_config_invalid_values_are_partial(monkeypatch):
    monkeypatch.setenv("PRISM_PUSH_WEBHOOK_URL", "https://hooks.example.com/push")
    monkeypatch.setenv("PRISM_PUSH_WEBHOOK_HEADERS", "not-json")
    monkeypatch.setenv("PRISM_PUSH_NTFY_TOPIC", "bad topic!")
    config = push_outbox.load_push_config()
    assert config.channels["webhook"].configured is False
    assert config.channels["webhook"].partial is True
    assert config.channels["ntfy"].configured is False
    assert config.channels["ntfy"].partial is True
    assert config.configured_channels == []


def test_push_worker_start_once_and_disable_switch(monkeypatch):
    original = main._push_worker_started
    try:
        main._push_worker_started = False
        # 禁用开关开着时不启动（fixture 默认设置）。
        with patch.object(main.threading, "Thread") as thread_cls:
            main._start_background_push_worker_once()
            thread_cls.assert_not_called()
            assert main._push_worker_started is False

            monkeypatch.delenv("PRISM_DISABLE_BACKGROUND_SYNC", raising=False)
            main._start_background_push_worker_once()
            assert main._push_worker_started is True
            assert thread_cls.call_count == 1
            assert thread_cls.call_args.kwargs["name"] == "prism_push_worker"
            # 只启动一次。
            main._start_background_push_worker_once()
            assert thread_cls.call_count == 1
    finally:
        main._push_worker_started = original


# ----------------- 状态 / 重试 API -----------------

def _admin_client() -> TestClient:
    fixtures._reset_rate_limits()
    with database.SessionLocal() as db:
        adm = auth_portal.get_primary_admin(db)
        assert adm is not None
        username = adm.username
    client = TestClient(main.app)
    res = client.post(
        "/api/auth/login",
        json={"username": username,
              "password": fixtures._current_password(),
              "remember": True},
        headers=fixtures.CSRF_HEADERS,
    )
    assert res.status_code == 200, res.text
    return client


def test_push_status_and_retry_api(monkeypatch):
    _configure_telegram(monkeypatch)
    monkeypatch.setenv("PRISM_PUSH_BARK_SERVER", "https://bark.example.com")
    mb_id = _make_mailbox("hub@pushapi.example")
    pending_id = _make_mail(mb_id, "api pending mail")
    failed_id = _make_mail(mb_id, "api failed mail")
    assert _enqueue(pending_id) == 1
    assert _enqueue(failed_id) == 1
    failed_row = _outbox_rows(failed_id)[0]
    with database.SessionLocal() as db:
        db.query(database.PushOutbox).filter_by(id=failed_row.id).update({
            database.PushOutbox.status: "failed",
            database.PushOutbox.attempts: 8,
            database.PushOutbox.last_error: "HTTP 500",
        })
        db.commit()

    anon = TestClient(main.app)
    assert anon.get("/api/push/status").status_code in (401, 403)
    assert anon.post("/api/push/retry-failed", json={},
                     headers=fixtures.CSRF_HEADERS).status_code in (401, 403)

    client = _admin_client()
    res = client.get("/api/push/status")
    assert res.status_code == 200, res.text
    assert FAKE_TOKEN not in res.text
    assert FAKE_CHAT_ID not in res.text
    payload = res.json()
    assert payload["enabled"] is True
    assert payload["channels"]["telegram"] == {"configured": True, "partial": False}
    assert payload["channels"]["bark"] == {"configured": False, "partial": True}
    assert payload["channels"]["ntfy"]["configured"] is False
    assert payload["channels"]["webhook"]["configured"] is False
    assert payload["outbox"]["pending"] >= 1
    assert payload["outbox"]["failed"] >= 1
    assert payload["outbox"]["total"] == (
        payload["outbox"]["pending"] + payload["outbox"]["sent"]
        + payload["outbox"]["failed"]
    )
    assert payload["rules"]["code_bypasses_allowed_domains"] is True

    # 指定 ids 重试。
    res = client.post("/api/push/retry-failed", json={"ids": [failed_row.id]},
                      headers=fixtures.CSRF_HEADERS)
    assert res.status_code == 200, res.text
    assert res.json() == {"reset": 1}
    row = _outbox_rows(failed_id)[0]
    assert row.status == "pending" and row.attempts == 0

    # 无 body 重试全部 failed。
    with database.SessionLocal() as db:
        db.query(database.PushOutbox).filter_by(id=failed_row.id).update(
            {database.PushOutbox.status: "failed"}
        )
        db.commit()
    res = client.post("/api/push/retry-failed", headers=fixtures.CSRF_HEADERS)
    assert res.status_code == 200, res.text
    assert res.json()["reset"] >= 1
    assert _outbox_rows(failed_id)[0].status == "pending"


# ----------------- 迁移 -----------------

def test_migration_push_outbox_partial_table(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'old.db'}")
    with engine.begin() as conn:
        conn.execute(text(
            "CREATE TABLE push_outbox (id INTEGER PRIMARY KEY, dedup_key VARCHAR(255))"
        ))
        conn.execute(text(
            "INSERT INTO push_outbox (id, dedup_key) VALUES (1, 'mail:1:telegram')"
        ))

    database.run_migrations_on_engine(engine)
    database.run_migrations_on_engine(engine)  # idempotent

    with engine.connect() as conn:
        columns = {row[1] for row in conn.execute(text("PRAGMA table_info(push_outbox)"))}
        assert {
            "mail_id", "channel", "dedup_key", "status", "attempts",
            "next_retry_at", "last_error", "payload_json",
            "created_at", "updated_at", "sent_at",
        } <= columns
        indexes = {row[1] for row in conn.execute(text("PRAGMA index_list(push_outbox)"))}
        assert "ix_push_outbox_status_next_retry" in indexes
        assert "uq_push_outbox_dedup_key" in indexes
    engine.dispose()
