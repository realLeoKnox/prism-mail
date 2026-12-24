"""Tests for original-recipient domain classification (forwarding hub scenario).

Covers header parsing priority (To/Cc -> Delivered-To chain -> X-Original-To),
auto-tagging on both ingestion paths (external IMAP + local Maildir), the
/api/mails recipient filters, the /api/recipient-domains tree, idempotent
backfill, and SQLite column migration on a pre-existing mails table.
"""
import email
import json
import os
from email import policy
from email.message import EmailMessage
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, text

import test_security_and_api as fixtures

main = fixtures.main
database = fixtures.database
auth_portal = fixtures.auth_portal

HUB = "hub@hub.rdtest.example"


def _parse(headers, hub=HUB):
    raw = "".join(f"{name}: {value}\n" for name, value in headers)
    raw += "\nbody\n"
    msg = email.message_from_string(raw, policy=policy.default)
    return main.extract_original_recipient(msg, hub)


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


def _make_mailbox(address: str, owner_id=None, external: bool = False) -> int:
    domain_name = address.split("@", 1)[1]
    with database.SessionLocal() as db:
        domain = db.query(database.Domain).filter_by(name=domain_name).first()
        if domain is None:
            domain = database.Domain(name=domain_name, is_external=external)
            db.add(domain)
            db.commit()
        mb = db.query(database.Mailbox).filter_by(address=address).first()
        if mb is None:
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


def _make_mail(mailbox_id: int, subject: str, recipient: str, **kwargs) -> int:
    tags = kwargs.pop("tags", [])
    with database.SessionLocal() as db:
        mail = database.Mail(
            mailbox_id=mailbox_id,
            folder=kwargs.pop("folder", "inbox"),
            sender="sender@example.net",
            recipient=recipient,
            subject=subject,
            body_text="body",
            is_read=kwargs.pop("is_read", False),
            tags_json=json.dumps(tags, ensure_ascii=False),
            **kwargs,
        )
        db.add(mail)
        db.commit()
        return mail.id


# ----------------- parsing priority -----------------

def test_parse_to_wins_over_delivered_and_x_original():
    address, domain = _parse([
        ("To", "Leo <Test886@APLOA.example>"),
        ("Delivered-To", HUB),
        ("Delivered-To", "someone@outlook.example"),
        ("X-Original-To", "alias@catch.example"),
    ])
    assert (address, domain) == ("test886@aploa.example", "aploa.example")


def test_parse_multi_address_and_cc():
    # Multi-address To: first non-hub address wins.
    assert _parse([("To", "A <a@one.example>, B <b@two.example>")]) == (
        "a@one.example", "one.example",
    )
    # To is only the hub, Cc carries the original recipient.
    assert _parse([("To", HUB), ("Cc", "Leo <leo@outlook.example>")]) == (
        "leo@outlook.example", "outlook.example",
    )
    # Hub listed alongside the original in To: original still wins.
    assert _parse([("To", f"{HUB}, leo@outlook.example")]) == (
        "leo@outlook.example", "outlook.example",
    )


def test_parse_delivered_to_chain_excludes_hub():
    # Chain is prepended per hop: hub (top) -> forwarder -> original (tail).
    address, domain = _parse([
        ("To", "undisclosed-recipients:;"),
        ("Delivered-To", HUB),
        ("Delivered-To", "leo@forwarder.example"),
        ("Delivered-To", "Leo <leo@outlook.example>"),
        ("X-Original-To", "alias@catch.example"),
    ])
    assert (address, domain) == ("leo@outlook.example", "outlook.example")


def test_parse_x_original_to_fallback():
    assert _parse([
        ("To", HUB),
        ("Delivered-To", HUB),
        ("X-Original-To", "alias@catch.example"),
    ]) == ("alias@catch.example", "catch.example")


def test_parse_direct_hub_mail_falls_back_to_hub():
    assert _parse([("To", f"Hub <{HUB}>"), ("Delivered-To", HUB)]) == (
        HUB, "hub.rdtest.example",
    )


def test_parse_github_notification_addresses():
    assert _parse([("To", "owner/repo <repo@noreply.github.com>")]) == (
        "repo@noreply.github.com", "noreply.github.com",
    )
    assert _parse([("To", "notifications@github.com")]) == (
        "notifications@github.com", "github.com",
    )


def test_parse_unparseable_leaves_empty_without_error():
    assert _parse([("To", "undisclosed-recipients:;")]) == ("", "")
    assert _parse([("To", "not an address")]) == ("", "")
    assert _parse([]) == ("", "")
    assert main.extract_original_recipient(None, HUB) == ("", "")
    assert main.parse_original_recipient_from_string("", HUB) == ("", "")
    assert main.parse_original_recipient_from_string(
        "Leo <Leo@Outlook.example>, other@two.example", HUB
    ) == ("leo@outlook.example", "outlook.example")


def test_classification_tags_merge_and_dedupe():
    tags = main._merge_tags(
        ["验证码", "域:aploa.example"],
        main.recipient_classification_tags("test@aploa.example", "aploa.example"),
    )
    assert tags == ["验证码", "域:aploa.example", "收件人:test@aploa.example"]
    assert main.recipient_classification_tags("", "") == []


# ----------------- ingestion: external IMAP -----------------

def test_external_imap_ingestion_classifies_and_tags():
    hub = "hub@rdimap.example"
    mb_id = _make_mailbox(hub, external=True)
    eml = EmailMessage()
    eml["From"] = "noreply@service.example"
    eml["To"] = "Test886@Catch.RdImap.Example"
    eml["Delivered-To"] = hub
    eml["Subject"] = "Your verification code and invoice"
    eml.set_content("Your verification code is 123456. Invoice attached.")
    raw = eml.as_bytes()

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
            return ("UIDVALIDITY", [b"777"])

        def uid(self, action, *args):
            if action == "search":
                return ("OK", [b"1"])
            return ("OK", [(b"1 (FLAGS ())", raw)])

        def logout(self):
            pass

    main._clear_ext_sync_backoff(mb_id)
    with patch.object(main, "validate_external_mail_endpoint", return_value=["127.0.0.1"]), \
         patch.object(main, "SafeIMAP4_SSL", FakeIMAP):
        with database.SessionLocal() as db:
            mb = db.get(database.Mailbox, mb_id)
            assert main.sync_single_external_mailbox(db, mb, max_fetch=10) == 1
            mail = db.query(database.Mail).filter_by(mailbox_id=mb_id).one()
            assert mail.recipient_address == "test886@catch.rdimap.example"
            assert mail.recipient_domain == "catch.rdimap.example"
            # Classification tags coexist with verification/billing tags, deduped.
            assert mail.tags.count("域:catch.rdimap.example") == 1
            assert mail.tags.count("收件人:test886@catch.rdimap.example") == 1
            assert "验证码" in mail.tags
            assert "账单" in mail.tags
    main._clear_ext_sync_backoff(mb_id)


# ----------------- ingestion: local Maildir -----------------

def test_maildir_ingestion_classifies_inbox_not_sent():
    domain = "rdmail.example"
    hub = f"hub@{domain}"
    base = os.path.join(fixtures._VMAIL_DIR, domain, "hub", "Maildir")
    new_dir = os.path.join(base, "new")
    sent_dir = os.path.join(base, ".Sent", "cur")
    os.makedirs(new_dir, exist_ok=True)
    os.makedirs(sent_dir, exist_ok=True)

    inbox_msg = EmailMessage()
    inbox_msg["From"] = "noreply@service.example"
    inbox_msg["To"] = "Alias@Catch.RdMail.Example"
    inbox_msg["Delivered-To"] = hub
    inbox_msg["Subject"] = "Maildir forwarded mail"
    inbox_msg["Message-ID"] = "<rdmail-inbox-1@example.net>"
    inbox_msg.set_content("forwarded body")
    with open(os.path.join(new_dir, "rdmail_inbox_1"), "wb") as fh:
        fh.write(inbox_msg.as_bytes())

    sent_msg = EmailMessage()
    sent_msg["From"] = hub
    sent_msg["To"] = "friend@elsewhere.example"
    sent_msg["Subject"] = "Maildir sent mail"
    sent_msg["Message-ID"] = "<rdmail-sent-1@example.net>"
    sent_msg.set_content("sent body")
    with open(os.path.join(sent_dir, "rdmail_sent_1:2,S"), "wb") as fh:
        fh.write(sent_msg.as_bytes())

    with database.SessionLocal() as db:
        main.sync_maildir_to_db(
            db, force=True, sync_external=False, target_address=hub
        )
        mb = db.query(database.Mailbox).filter_by(address=hub).one()
        inbox_mail = (
            db.query(database.Mail)
            .filter_by(mailbox_id=mb.id, subject="Maildir forwarded mail")
            .one()
        )
        assert inbox_mail.recipient_address == "alias@catch.rdmail.example"
        assert inbox_mail.recipient_domain == "catch.rdmail.example"
        assert "域:catch.rdmail.example" in inbox_mail.tags
        assert "收件人:alias@catch.rdmail.example" in inbox_mail.tags

        sent_mail = (
            db.query(database.Mail)
            .filter_by(mailbox_id=mb.id, subject="Maildir sent mail")
            .one()
        )
        # Sent mail's recipient is the other party, not a classification identity.
        assert not sent_mail.recipient_address
        assert not sent_mail.recipient_domain
        assert not any(t.startswith(("域:", "收件人:")) for t in sent_mail.tags)


# ----------------- API filters + domain tree -----------------

def test_api_recipient_filters_and_domain_tree():
    mb_id = _make_mailbox("hub@rdapi.example")
    _make_mail(mb_id, "rdapi one a1", "a@one.rdapi.example",
               recipient_address="a@one.rdapi.example",
               recipient_domain="one.rdapi.example", is_read=True)
    _make_mail(mb_id, "rdapi one a2", "a@one.rdapi.example",
               recipient_address="a@one.rdapi.example",
               recipient_domain="one.rdapi.example")
    _make_mail(mb_id, "rdapi one b", "b@one.rdapi.example",
               recipient_address="b@one.rdapi.example",
               recipient_domain="one.rdapi.example")
    _make_mail(mb_id, "rdapi two c", "c@two.rdapi.example",
               recipient_address="c@two.rdapi.example",
               recipient_domain="two.rdapi.example")
    # Sent mail with the same classification must not enter the tree.
    _make_mail(mb_id, "rdapi sent", "a@one.rdapi.example", folder="sent",
               recipient_address="a@one.rdapi.example",
               recipient_domain="one.rdapi.example")

    # A member-owned mailbox is outside the admin's accessible scope.
    with database.SessionLocal() as db:
        member = db.query(database.User).filter_by(username="rd_member").first()
        if member is None:
            member = database.User(username="rd_member", role="member")
            db.add(member)
            db.commit()
        member_id = member.id
    member_mb_id = _make_mailbox("member@rdapi.example", owner_id=member_id)
    _make_mail(member_mb_id, "rdapi member mail", "a@one.rdapi.example",
               recipient_address="a@one.rdapi.example",
               recipient_domain="one.rdapi.example")

    client = _admin_client()

    res = client.get("/api/mails", params={"recipient_domain": "ONE.RDAPI.EXAMPLE"})
    assert res.status_code == 200, res.text
    payload = res.json()
    assert payload["total"] == 3
    assert {item["recipient_domain"] for item in payload["items"]} == {"one.rdapi.example"}
    assert all(item["recipient_address"].endswith("@one.rdapi.example")
               for item in payload["items"])

    res = client.get("/api/mails", params={"recipient_address": "A@one.rdapi.example"})
    assert res.json()["total"] == 2

    res = client.get("/api/mails", params={
        "recipient_domain": "two.rdapi.example",
        "recipient_address": "a@one.rdapi.example",
    })
    assert res.json()["total"] == 0

    res = client.get("/api/mails/counts",
                     params={"recipient_domain": "one.rdapi.example"})
    assert res.json()["inbox"] == 3
    assert res.json()["inbox_unread"] == 2

    res = client.get("/api/recipient-domains")
    assert res.status_code == 200, res.text
    tree = res.json()
    assert tree["total"] == sum(d["count"] for d in tree["domains"])
    by_domain = {d["domain"]: d for d in tree["domains"]}
    one = by_domain["one.rdapi.example"]
    assert one["count"] == 3  # member mail and sent mail excluded
    assert one["unread_count"] == 2
    assert [(r["address"], r["count"], r["unread_count"]) for r in one["recipients"]] == [
        ("a@one.rdapi.example", 2, 1),
        ("b@one.rdapi.example", 1, 1),
    ]
    assert by_domain["two.rdapi.example"]["count"] == 1

    anon = TestClient(main.app)
    assert anon.get("/api/recipient-domains").status_code in (401, 403)


# ----------------- backfill -----------------

def test_backfill_idempotent_and_preserves_existing():
    hub = "hub@rdback.example"
    mb_id = _make_mailbox(hub)
    alias_id = _make_mail(mb_id, "rdback alias", "Leo <Alias@Catch.RdBack.Example>",
                          tags=["验证码"])
    hub_id = _make_mail(mb_id, "rdback hub", hub)
    junk_id = _make_mail(mb_id, "rdback junk", "undisclosed-recipients:;")
    sent_id = _make_mail(mb_id, "rdback sent", "friend@elsewhere.example",
                         folder="sent")
    prefilled_id = _make_mail(
        mb_id, "rdback prefilled", "x@pre.rdback.example",
        recipient_address="x@pre.rdback.example",
        recipient_domain="pre.rdback.example", tags=["账单"],
    )

    with database.SessionLocal() as db:
        assert main.backfill_recipient_classification(db) >= 3

        alias = db.get(database.Mail, alias_id)
        assert alias.recipient_address == "alias@catch.rdback.example"
        assert alias.recipient_domain == "catch.rdback.example"
        assert alias.tags.count("验证码") == 1
        assert "域:catch.rdback.example" in alias.tags
        assert "收件人:alias@catch.rdback.example" in alias.tags

        hub_mail = db.get(database.Mail, hub_id)
        assert hub_mail.recipient_address == hub
        assert hub_mail.recipient_domain == "rdback.example"

        assert not db.get(database.Mail, junk_id).recipient_address
        assert not db.get(database.Mail, sent_id).recipient_address

        prefilled = db.get(database.Mail, prefilled_id)
        assert prefilled.recipient_address == "x@pre.rdback.example"
        assert "账单" in prefilled.tags
        assert "域:pre.rdback.example" in prefilled.tags

        snapshot = {
            m.id: (m.recipient_address, m.recipient_domain, tuple(m.tags))
            for m in db.query(database.Mail).filter(
                database.Mail.id.in_([alias_id, hub_id, prefilled_id])
            ).all()
        }
        # Second run is a no-op: no updates, no duplicated tags.
        assert main.backfill_recipient_classification(db) == 0
        for mail_id, expected in snapshot.items():
            mail = db.get(database.Mail, mail_id)
            assert (mail.recipient_address, mail.recipient_domain,
                    tuple(mail.tags)) == expected


# ----------------- migration on pre-existing DB -----------------

def test_migration_adds_recipient_columns_to_existing_mails_table(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'old.db'}")
    with engine.begin() as conn:
        conn.execute(text(
            "CREATE TABLE mails ("
            "id INTEGER PRIMARY KEY, mailbox_id INTEGER, folder VARCHAR(30), "
            "maildir_key VARCHAR(255), created_at DATETIME, received_at DATETIME)"
        ))
        conn.execute(text(
            "INSERT INTO mails (id, mailbox_id, maildir_key) VALUES (1, 1, 'k1')"
        ))

    database.run_migrations_on_engine(engine)
    database.run_migrations_on_engine(engine)  # idempotent

    with engine.connect() as conn:
        columns = {row[1] for row in conn.execute(text("PRAGMA table_info(mails)"))}
        assert {"recipient_address", "recipient_domain"} <= columns
        row = conn.execute(text(
            "SELECT recipient_address, recipient_domain FROM mails WHERE id = 1"
        )).one()
        assert row == ("", "")
        indexes = {row[1] for row in conn.execute(text("PRAGMA index_list(mails)"))}
        assert "ix_mails_recipient_address" in indexes
        assert "ix_mails_recipient_domain" in indexes
    engine.dispose()
