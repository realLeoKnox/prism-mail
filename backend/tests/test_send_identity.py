"""Tests for the send-identity channel abstraction.

Covers: smtp identities derived from mailboxes sending via the original
SMTP path (mocked), oauth2 identities failing explicitly with 501 and
never falling back to another identity, the identities API not leaking
credentials, and OAuth2 tokens being Fernet-encrypted at rest.
"""
import itertools
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import text

import test_security_and_api as fixtures

main = fixtures.main
database = fixtures.database
auth_portal = fixtures.auth_portal

import send_identity  # noqa: E402

_counter = itertools.count(1)
_created_mailbox_ids = []
_created_identity_ids = []

SMTP_SECRET = "sidtest-smtp-secret-xyz"
REFRESH_SECRET = "sidtest-refresh-secret-xyz"
ACCESS_SECRET = "sidtest-access-secret-xyz"


def _uniq(prefix: str) -> str:
    return f"{prefix}{next(_counter)}"


def _admin_client() -> TestClient:
    fixtures._reset_rate_limits()
    with database.SessionLocal() as db:
        adm = auth_portal.get_primary_admin(db)
        assert adm is not None
        username = adm.username
    client = TestClient(main.app)
    res = client.post(
        "/api/auth/login",
        json={
            "username": username,
            "password": fixtures._current_password(),
            "remember": True,
        },
        headers=fixtures.CSRF_HEADERS,
    )
    assert res.status_code == 200, res.text
    return client


def _admin_id() -> int:
    with database.SessionLocal() as db:
        return auth_portal.get_primary_admin(db).id


def _make_external_mailbox() -> tuple[int, str]:
    address = f"{_uniq('ext')}@sidtest.example"
    with database.SessionLocal() as db:
        domain = db.query(database.Domain).filter_by(name="sidtest.example").first()
        if domain is None:
            domain = database.Domain(name="sidtest.example", is_external=True)
            db.add(domain)
            db.commit()
        mb = database.Mailbox(
            domain_id=domain.id,
            owner_id=_admin_id(),
            prefix=address.split("@", 1)[0],
            address=address,
            name="SID Test External",
            is_external=True,
            provider="custom",
            imap_host="imap.sidtest.example",
            imap_port=993,
            smtp_host="smtp.sidtest.example",
            smtp_port=465,
        )
        mb.set_auth_password(SMTP_SECRET)
        db.add(mb)
        db.commit()
        _created_mailbox_ids.append(mb.id)
        return mb.id, address


def _make_oauth_identity(client: TestClient, channel_type: str = "oauth2_graph") -> tuple[str, str]:
    address = f"{_uniq('oauth')}@outlook.sidtest.example"
    res = client.post(
        "/api/identities",
        json={
            "address": address,
            "channel_type": channel_type,
            "display_name": "SID Test OAuth",
            "scopes": "Mail.Send offline_access",
        },
        headers=fixtures.CSRF_HEADERS,
    )
    assert res.status_code == 200, res.text
    identity = res.json()["identity"]
    _created_identity_ids.append(int(identity["id"].split(":", 1)[1]))
    return identity["id"], address


@pytest.fixture(autouse=True)
def _cleanup_created():
    yield
    with database.SessionLocal() as db:
        for row_id in _created_identity_ids:
            row = db.query(database.SendIdentity).filter_by(id=row_id).first()
            if row is not None:
                db.delete(row)
        for mb_id in _created_mailbox_ids:
            db.query(database.Mail).filter_by(mailbox_id=mb_id).delete()
            mb = db.query(database.Mailbox).filter_by(id=mb_id).first()
            if mb is not None:
                db.delete(mb)
        db.commit()
    _created_identity_ids.clear()
    _created_mailbox_ids.clear()


class _FakeSMTPSSL:
    instances = []

    def __init__(self, host, port, validated_ips, context, timeout=20):
        self.host = host
        self.port = port
        self.login_args = None
        self.sent = []
        _FakeSMTPSSL.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def login(self, user, password):
        self.login_args = (user, password)

    def send_message(self, msg, from_addr=None, to_addrs=None):
        self.sent.append((msg, from_addr, to_addrs))


def _mock_smtp():
    _FakeSMTPSSL.instances = []
    return (
        patch.object(main, "SafeSMTP_SSL", _FakeSMTPSSL),
        patch.object(main, "validate_external_mail_endpoint", return_value=["203.0.113.10"]),
    )


def _sent_count(sender: str, subject: str) -> int:
    with database.SessionLocal() as db:
        return (
            db.query(database.Mail)
            .filter_by(folder="sent", sender=sender, subject=subject)
            .count()
        )


# ----------------- listing / no credential leak -----------------

def test_identities_list_smtp_and_oauth_without_leaking_credentials():
    client = _admin_client()
    mb_id, ext_addr = _make_external_mailbox()
    oauth_id, oauth_addr = _make_oauth_identity(client)
    # Give the oauth identity tokens directly in DB (future OAuth flow does this).
    with database.SessionLocal() as db:
        row = db.query(database.SendIdentity).filter_by(address=oauth_addr).first()
        row.set_refresh_token(REFRESH_SECRET)
        row.set_access_token(ACCESS_SECRET)
        db.commit()

    res = client.get("/api/identities")
    assert res.status_code == 200, res.text
    for secret in (SMTP_SECRET, REFRESH_SECRET, ACCESS_SECRET, "enc:v1:"):
        assert secret not in res.text
    items = {item["address"]: item for item in res.json()["items"]}

    smtp_item = items[ext_addr]
    assert smtp_item["id"] == f"smtp:mailbox:{mb_id}"
    assert smtp_item["channel_type"] == "smtp"
    assert smtp_item["available"] is True
    assert smtp_item["has_credentials"] is True
    assert smtp_item["mailbox_id"] == mb_id

    oauth_item = items[oauth_addr]
    assert oauth_item["id"] == oauth_id
    assert oauth_item["channel_type"] == "oauth2_graph"
    assert oauth_item["provider"] == "microsoft"
    assert oauth_item["available"] is False
    assert "OAuth2 通道尚未实现" in oauth_item["unavailable_reason"]
    assert oauth_item["has_credentials"] is True
    for item in res.json()["items"]:
        for key in item:
            assert "token" not in key or key == "token_expires_at"
            assert "password" not in key


def test_identities_requires_login():
    assert TestClient(main.app).get("/api/identities").status_code == 401


def test_create_identity_validation():
    client = _admin_client()
    # smtp identities are derived from mailboxes, never created directly.
    res = client.post(
        "/api/identities",
        json={"address": "a@sidtest.example", "channel_type": "smtp"},
        headers=fixtures.CSRF_HEADERS,
    )
    assert res.status_code == 400
    res = client.post(
        "/api/identities",
        json={"address": "not-an-address", "channel_type": "oauth2_graph"},
        headers=fixtures.CSRF_HEADERS,
    )
    assert res.status_code == 400
    identity_id, address = _make_oauth_identity(client, channel_type="oauth2_gmail")
    res = client.post(
        "/api/identities",
        json={"address": address, "channel_type": "oauth2_gmail"},
        headers=fixtures.CSRF_HEADERS,
    )
    assert res.status_code == 409


# ----------------- token encryption at rest -----------------

def test_oauth_tokens_encrypted_at_rest():
    client = _admin_client()
    _, address = _make_oauth_identity(client)
    with database.SessionLocal() as db:
        row = db.query(database.SendIdentity).filter_by(address=address).first()
        row.set_refresh_token(REFRESH_SECRET)
        row.set_access_token(ACCESS_SECRET)
        db.commit()
        row_id = row.id
        raw_access, raw_refresh = db.execute(
            text("SELECT access_token_enc, refresh_token_enc FROM send_identities WHERE id = :id"),
            {"id": row_id},
        ).fetchone()
        assert raw_access.startswith("enc:v1:") and ACCESS_SECRET not in raw_access
        assert raw_refresh.startswith("enc:v1:") and REFRESH_SECRET not in raw_refresh
        db.expire_all()
        row = db.query(database.SendIdentity).filter_by(id=row_id).first()
        assert row.get_access_token() == ACCESS_SECRET
        assert row.get_refresh_token() == REFRESH_SECRET


# ----------------- smtp identity sends via original path -----------------

def test_web_send_via_smtp_identity_uses_original_smtp_path():
    client = _admin_client()
    mb_id, ext_addr = _make_external_mailbox()
    subject = _uniq("sid-smtp-identity-")
    p1, p2 = _mock_smtp()
    with p1, p2:
        res = client.post(
            "/api/mails",
            json={
                "identity_id": f"smtp:mailbox:{mb_id}",
                "recipient": "rcpt@example.org",
                "subject": subject,
                "body_text": "hello via smtp identity",
            },
            headers=fixtures.CSRF_HEADERS,
        )
    assert res.status_code == 200, res.text
    assert len(_FakeSMTPSSL.instances) == 1
    conn = _FakeSMTPSSL.instances[0]
    assert conn.host == "smtp.sidtest.example" and conn.port == 465
    assert conn.login_args == (ext_addr, SMTP_SECRET)
    assert conn.sent[0][1] == ext_addr
    assert conn.sent[0][2] == ["rcpt@example.org"]
    assert _sent_count(ext_addr, subject) == 1


def test_web_send_via_mailbox_id_unchanged():
    client = _admin_client()
    mb_id, ext_addr = _make_external_mailbox()
    subject = _uniq("sid-mailbox-id-")
    p1, p2 = _mock_smtp()
    with p1, p2:
        res = client.post(
            "/api/mails",
            json={
                "mailbox_id": mb_id,
                "recipient": "rcpt@example.org",
                "subject": subject,
                "body_text": "hello via mailbox_id",
            },
            headers=fixtures.CSRF_HEADERS,
        )
    assert res.status_code == 200, res.text
    assert len(_FakeSMTPSSL.instances) == 1
    assert _sent_count(ext_addr, subject) == 1


def test_agent_send_via_smtp_identity():
    client = _admin_client()
    mb_id, ext_addr = _make_external_mailbox()
    subject = _uniq("sid-agent-smtp-")
    p1, p2 = _mock_smtp()
    with p1, p2:
        res = client.post(
            "/api/agent/send",
            json={
                "identity_id": f"smtp:mailbox:{mb_id}",
                "to": "rcpt@example.org",
                "subject": subject,
                "text": "hello via agent identity",
            },
            headers=fixtures.CSRF_HEADERS,
        )
    assert res.status_code == 200, res.text
    assert res.json()["from"] == ext_addr
    assert res.json()["channel_type"] == "smtp"
    assert len(_FakeSMTPSSL.instances) == 1
    assert _sent_count(ext_addr, subject) == 1


# ----------------- oauth2 identity: explicit 501, nothing sent -----------------

def test_web_send_via_oauth_identity_501_and_nothing_sent():
    client = _admin_client()
    oauth_id, oauth_addr = _make_oauth_identity(client)
    subject = _uniq("sid-oauth-web-")
    p1, p2 = _mock_smtp()
    with p1, p2, patch.object(main.smtplib, "SMTP", _FakeSMTPSSL):
        res = client.post(
            "/api/mails",
            json={
                "identity_id": oauth_id,
                "recipient": "rcpt@example.org",
                "subject": subject,
                "body_text": "must not be sent",
            },
            headers=fixtures.CSRF_HEADERS,
        )
    assert res.status_code == 501, res.text
    assert "OAuth2 通道尚未实现" in res.json()["detail"]
    assert _FakeSMTPSSL.instances == []
    assert _sent_count(oauth_addr, subject) == 0


def test_agent_send_via_oauth_identity_501_and_nothing_sent():
    client = _admin_client()
    oauth_id, oauth_addr = _make_oauth_identity(client)
    subject = _uniq("sid-oauth-agent-")
    p1, p2 = _mock_smtp()
    with p1, p2, patch.object(main.smtplib, "SMTP", _FakeSMTPSSL):
        res = client.post(
            "/api/agent/send",
            json={
                "identity_id": oauth_id,
                "to": "rcpt@example.org",
                "subject": subject,
                "text": "must not be sent",
            },
            headers=fixtures.CSRF_HEADERS,
        )
    assert res.status_code == 501, res.text
    assert "OAuth2 通道尚未实现" in res.json()["detail"]
    assert _FakeSMTPSSL.instances == []
    assert _sent_count(oauth_addr, subject) == 0


def test_agent_send_from_oauth_only_address_does_not_auto_create_mailbox():
    """from_address 只有 oauth2 身份时必须 501，绝不自动建本地邮箱降级发出。"""
    client = _admin_client()
    _, oauth_addr = _make_oauth_identity(client)
    subject = _uniq("sid-oauth-addr-")
    p1, p2 = _mock_smtp()
    with p1, p2, patch.object(main.smtplib, "SMTP", _FakeSMTPSSL):
        res = client.post(
            "/api/agent/send",
            json={
                "from_address": oauth_addr,
                "to": "rcpt@example.org",
                "subject": subject,
                "text": "must not be sent",
                # auto_create_mailbox defaults to True
            },
            headers=fixtures.CSRF_HEADERS,
        )
    assert res.status_code == 501, res.text
    assert "OAuth2 通道尚未实现" in res.json()["detail"]
    assert _FakeSMTPSSL.instances == []
    assert _sent_count(oauth_addr, subject) == 0
    with database.SessionLocal() as db:
        assert db.query(database.Mailbox).filter_by(address=oauth_addr).first() is None


def test_unknown_identity_404_and_missing_selector_400():
    client = _admin_client()
    for identity_id in ("oauth2:99999999", "smtp:mailbox:99999999", "bogus"):
        res = client.post(
            "/api/mails",
            json={
                "identity_id": identity_id,
                "recipient": "rcpt@example.org",
                "subject": "x",
                "body_text": "x",
            },
            headers=fixtures.CSRF_HEADERS,
        )
        assert res.status_code == 404, (identity_id, res.text)
    res = client.post(
        "/api/mails",
        json={"recipient": "rcpt@example.org", "subject": "x", "body_text": "x"},
        headers=fixtures.CSRF_HEADERS,
    )
    assert res.status_code == 400


# ----------------- channel unit behavior -----------------

def test_oauth_channel_raises_not_implemented_without_touching_transport():
    row = database.SendIdentity(
        user_id=1,
        address="unit@outlook.sidtest.example",
        channel_type="oauth2_gmail",
        provider="google",
    )
    identity = send_identity.identity_for_row(row)
    called = []
    with pytest.raises(NotImplementedError):
        send_identity.dispatch_send(identity, lambda: called.append(True))
    assert called == []
    with pytest.raises(send_identity.ChannelNotImplementedError):
        send_identity.get_channel("carrier_pigeon")
