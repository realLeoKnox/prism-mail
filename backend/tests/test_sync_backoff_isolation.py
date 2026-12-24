"""Regression tests for external IMAP sync backoff and per-mailbox isolation."""
import imaplib
from email.message import EmailMessage
from unittest.mock import patch

from sqlalchemy.exc import OperationalError

import test_security_and_api as fixtures

main = fixtures.main
database = fixtures.database


def _make_external_mailbox(address: str) -> int:
    domain_name = address.split("@", 1)[1]
    with database.SessionLocal() as db:
        domain = db.query(database.Domain).filter_by(name=domain_name).first()
        if domain is None:
            domain = database.Domain(name=domain_name)
            db.add(domain)
            db.commit()
        mb = database.Mailbox(
            domain_id=domain.id,
            prefix=address.split("@", 1)[0],
            address=address,
            name=address,
            is_external=True,
            provider="gmail",
            imap_host="imap.gmail.com",
            imap_port=993,
        )
        mb.set_auth_password("fake-application-password")
        db.add(mb)
        db.commit()
        mb_id = mb.id
    main._clear_ext_sync_backoff(mb_id)
    return mb_id


def test_auth_failure_backoff_skips_and_force_bypasses_then_success_clears():
    mb_id = _make_external_mailbox("backoff-auth@gmail.com")

    class FakeIMAP:
        attempts = 0
        fail_login = True

        def __init__(self, *args, **kwargs):
            pass

        def login(self, *args):
            FakeIMAP.attempts += 1
            if FakeIMAP.fail_login:
                raise imaplib.IMAP4.error(b"[AUTHENTICATIONFAILED] Invalid credentials")

        def _simple_command(self, *args):
            pass

        def select(self, *args, **kwargs):
            return ("OK", [b"0"])

        def response(self, code):
            return ("UIDVALIDITY", [b"900"])

        def uid(self, action, *args):
            return ("OK", [b""])

        def logout(self):
            pass

    with patch.object(main, "validate_external_mail_endpoint", return_value=["127.0.0.1"]), \
         patch.object(main, "SafeIMAP4_SSL", FakeIMAP):
        with database.SessionLocal() as db:
            mb = db.get(database.Mailbox, mb_id)
            assert main.sync_single_external_mailbox(db, mb) == 0
            assert FakeIMAP.attempts == 1
            assert mb.sync_status.startswith("backoff: auth_error")
            assert main._ext_backoff_remaining(mb_id) > 0

            # 退避期内自动同步直接跳过，不再尝试登录。
            assert main.sync_single_external_mailbox(db, mb) == 0
            assert FakeIMAP.attempts == 1
            assert mb.sync_status.startswith("backoff: auth")

            # 手动同步可绕过退避一次；再次失败退避升级。
            assert main.sync_single_external_mailbox(db, mb, force=True) == 0
            assert FakeIMAP.attempts == 2
            assert main._ext_backoff_remaining(mb_id) > main.EXT_AUTH_BACKOFF_BASE_SEC

            # 凭据恢复后手动同步成功并清零退避。
            FakeIMAP.fail_login = False
            assert main.sync_single_external_mailbox(db, mb, force=True) == 0
            assert FakeIMAP.attempts == 3
            assert main._ext_backoff_remaining(mb_id) == 0
            assert mb.sync_status == "ok"

            # 清零后自动同步不再被跳过。
            assert main.sync_single_external_mailbox(db, mb) == 0
            assert FakeIMAP.attempts == 4
    main._clear_ext_sync_backoff(mb_id)


def test_generic_failures_backoff_after_threshold():
    mb_id = _make_external_mailbox("backoff-generic@gmail.com")
    attempts = {"count": 0}

    class BrokenIMAP:
        def __init__(self, *args, **kwargs):
            attempts["count"] += 1
            raise OSError("connection reset by peer")

    with patch.object(main, "validate_external_mail_endpoint", return_value=["127.0.0.1"]), \
         patch.object(main, "SafeIMAP4_SSL", BrokenIMAP):
        with database.SessionLocal() as db:
            mb = db.get(database.Mailbox, mb_id)
            for _ in range(main.EXT_GENERIC_FAILURE_THRESHOLD):
                assert main.sync_single_external_mailbox(db, mb) == 0
            assert attempts["count"] == main.EXT_GENERIC_FAILURE_THRESHOLD
            assert main._ext_backoff_remaining(mb_id) > 0

            # 达到阈值后退避期内跳过，避免网络故障时狂打。
            assert main.sync_single_external_mailbox(db, mb) == 0
            assert attempts["count"] == main.EXT_GENERIC_FAILURE_THRESHOLD
    main._clear_ext_sync_backoff(mb_id)


def test_single_mailbox_exception_does_not_block_others():
    bad_id = _make_external_mailbox("isolation-bad@gmail.com")
    good_id = _make_external_mailbox("isolation-good@gmail.com")
    seen = []

    def fake_sync(db, mb, max_fetch=40, mode="hybrid", force=False):
        seen.append(mb.address)
        if mb.id == bad_id:
            # 模拟 session 已被污染的异常，循环层必须 rollback 并继续。
            raise OperationalError("SELECT 1", {}, Exception("database is locked"))
        if mb.id == good_id:
            return 5
        return 0

    main._last_ext_sync_ts = 0.0
    with patch.object(main, "sync_single_external_mailbox", side_effect=fake_sync):
        total = main.sync_all_external_mailboxes(force=False)
    assert total == 5
    assert "isolation-bad@gmail.com" in seen
    assert "isolation-good@gmail.com" in seen
    main._clear_ext_sync_backoff(bad_id)
    main._clear_ext_sync_backoff(good_id)


def test_single_mail_db_error_rolls_back_and_continues():
    mb_id = _make_external_mailbox("db-error-continue@gmail.com")
    eml = EmailMessage()
    eml["From"] = "source@example.net"
    eml["To"] = "db-error-continue@gmail.com"
    eml["Subject"] = "DB error continue"
    eml.set_content("body")
    raw = eml.as_bytes()

    class FakeIMAP:
        def __init__(self, *args, **kwargs):
            pass

        def login(self, *args):
            pass

        def _simple_command(self, *args):
            pass

        def select(self, *args, **kwargs):
            return ("OK", [b"2"])

        def response(self, code):
            return ("UIDVALIDITY", [b"901"])

        def uid(self, action, *args):
            if action == "search":
                return ("OK", [b"1 2"])
            return ("OK", [(b"1 (FLAGS ())", raw)])

        def logout(self):
            pass

    with patch.object(main, "validate_external_mail_endpoint", return_value=["127.0.0.1"]), \
         patch.object(main, "SafeIMAP4_SSL", FakeIMAP):
        with database.SessionLocal() as db:
            mb = db.get(database.Mailbox, mb_id)
            real_commit = db.commit
            state = {"calls": 0}

            def flaky_commit():
                state["calls"] += 1
                # 第 1 次是 UIDVALIDITY 落库，第 2 次是第一封邮件入库：让它失败。
                if state["calls"] == 2:
                    raise OperationalError("INSERT", {}, Exception("database is locked"))
                return real_commit()

            with patch.object(db, "commit", side_effect=flaky_commit):
                imported = main.sync_single_external_mailbox(db, mb, max_fetch=10)
            # 第一封失败、第二封成功，session 未被毒化。
            assert imported == 1
            assert mb.sync_status.startswith("partial_error")
            assert db.query(database.Mail).filter_by(mailbox_id=mb_id).count() == 1
    main._clear_ext_sync_backoff(mb_id)
