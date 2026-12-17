"""Tests for bot v12.104 — «🏰 قلعة هاريس الرقمية» (/castle).

50 Instagram/Facebook owner-only tools in one section: ownership
gate (bio code / official archive / declaration + admin approval),
archive intake that registers its owner and refuses another
person's archive, sensitive-tool gating, all 50 tools reachable
from the five group menus, kill switch, masked persistence.
No test touches a real platform (social_identity is mocked).
"""
import io
import json
import os
import sys
import tempfile
import time
import unittest
import zipfile
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("ENGINE_API_TOKEN", "test")
os.environ.setdefault("SCAN_APPROVAL_SECRET", "s" * 40)
_fd, _DB = tempfile.mkstemp(suffix=".sqlite3")
os.close(_fd)
os.environ["BOT_DB_PATH"] = _DB
os.environ.pop("DATABASE_URL", None)

import bot  # noqa: E402

CHAT = 777104
USER = 555104
OTHER = 555105
ROOT = os.path.join(os.path.dirname(__file__), "..")


def _archive_zip(username="haris.test"):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr(
            "personal_information/personal_information.json",
            json.dumps({"profile_user": [{
                "string_map_data": {
                    "Username": {"value": username},
                    "Name": {"value": "Haris Test"},
                    "Email": {"value": "haris.secret@example.com"},
                }}]}))
        z.writestr(
            "followers_and_following/followers_1.json",
            json.dumps([{"string_list_data": [
                {"value": "alice", "timestamp": 1700000000},
                {"value": "bob", "timestamp": 1700000100}]}]))
        z.writestr(
            "followers_and_following/following.json",
            json.dumps({"relationships_following": [
                {"string_list_data": [
                    {"value": "alice", "timestamp": 1700000200},
                    {"value": "carol", "timestamp": 1700000300}]}]}))
    return buf.getvalue()


class CastleGlue(unittest.TestCase):
    def setUp(self):
        bot.STATE.pop(CHAT, None)
        bot._CASTLE_FACTS.pop(USER, None)
        bot._CASTLE_FACTS.pop(OTHER, None)
        self.sent = []
        patcher = mock.patch.object(
            bot, "send",
            lambda chat_id, text, markup=None:
                self.sent.append((chat_id, text, markup)))
        patcher.start()
        self.addCleanup(patcher.stop)
        patcher2 = mock.patch.object(
            bot, "send_long",
            lambda chat_id, text, markup=None:
                self.sent.append((chat_id, text, markup)))
        patcher2.start()
        self.addCleanup(patcher2.stop)
        with bot.db() as conn:
            for table in ("castle_accounts", "castle_pending",
                          "castle_checks", "castle_snapshots",
                          "castle_alerts"):
                conn.execute(f"DELETE FROM {table}")
        self._env = mock.patch.dict(
            os.environ, {"CASTLE_ENABLED": "1"})
        self._env.start()
        self.addCleanup(self._env.stop)

    def _flat(self, markup):
        return [b["callback_data"]
                for row in (markup or {}).get("inline_keyboard", [])
                for b in row]

    def test_version_catalog_menu(self):
        self.assertEqual(bot.BOT_VERSION, "v12.110")
        self.assertIn("(105) القلعة الأولى", bot.CATALOG_NOTE)
        self.assertIn("castle_card", self._flat(bot.MAIN_KB))
        self.assertEqual(len(bot._CASTLE_TOOLS), 50)
        self.assertEqual([t[0] for t in bot._CASTLE_TOOLS],
                         list(range(1, 51)))

    def test_all_50_reachable_from_groups(self):
        seen = set()
        for idx in range(5):
            bot._castle_group_card(CHAT, USER, idx)
            for data in self._flat(self.sent[-1][2]):
                if data.startswith("castle:tool:"):
                    seen.add(int(data.split(":")[2]))
        self.assertEqual(seen, set(range(1, 51)))

    def test_home_and_command(self):
        bot.handle_message({"chat": {"id": CHAT},
                            "from": {"id": USER},
                            "text": "/castle"})
        self.assertIn("هاريس الرقمية", self.sent[-1][1])
        self.assertIn("castle:full",
                      self._flat(self.sent[-1][2]))
        self.assertIn("50 من المئة", self.sent[-1][1])

    def test_kill_switch(self):
        with mock.patch.dict(os.environ, {"CASTLE_ENABLED": "0"}):
            bot.castle_home(CHAT, USER)
        self.assertIn("موقوف", self.sent[-1][1])

    def test_sensitive_tool_gated_without_registration(self):
        # v12.106 link-only: prompt is the link, never an archive gate
        bot.castle_tool_start(CHAT, USER, 2)
        self.assertIn("بالرابط فقط", self.sent[-1][1])
        self.assertNotIn(CHAT, bot.STATE)

    def test_mine_button_registration_no_bio_code(self):
        # v12.105 simplification: link/@name + «✅ هذا حسابي»
        # registers instantly; no bio code is ever required.
        bot.castle_callback(CHAT, USER, "castle:reg:instagram")
        bot.castle_message_step(
            {"chat": {"id": CHAT}}, CHAT, USER,
            bot.STATE[CHAT], "@haris.test")
        state = bot.STATE[CHAT]
        self.assertEqual(state["step"], "castle_confirm_mine")
        self.assertIn("هذا حسابي", self.sent[-1][1])
        self.assertNotIn("رمز", self.sent[-1][1].split("هذا حسابي")[0][-40:])
        bot.castle_callback(CHAT, USER, "castle:mine")
        accounts = bot.castle_accounts(USER)
        self.assertEqual(len(accounts), 1)
        self.assertEqual(accounts[0]["username"], "haris.test")
        self.assertEqual(accounts[0]["proof_method"],
                         "self_declared_link")

    def test_bio_code_unknown_declares_honestly(self):
        bot.STATE[CHAT] = {"step": "castle_bio_code",
                           "platform": "instagram",
                           "username": "haris.test",
                           "code": "HARIS-ABC123"}
        with mock.patch.object(
                bot, "social_identity",
                return_value={"state": "unknown", "name": None,
                              "texts": [], "profile": {}}):
            bot.castle_callback(CHAT, USER, "castle:verify_bio")
        self.assertIn("حجبت القياس العام", self.sent[-1][1])
        self.assertEqual(bot.castle_accounts(USER), [])

    def test_archive_registers_owner_and_tool8(self):
        data = _archive_zip()
        msg = {"chat": {"id": CHAT},
               "document": {"file_id": "F1",
                            "file_name": "instagram.zip",
                            "file_size": len(data)}}
        with mock.patch.object(bot, "download_app_bytes",
                               return_value=data):
            bot.castle_archive_intake(
                CHAT, USER, msg,
                {"step": "castle_await_archive", "tool": 8})
        accounts = bot.castle_accounts(USER)
        self.assertEqual(len(accounts), 1)
        self.assertEqual(accounts[0]["proof_method"], "archive")
        joined = "\n".join(t for _c, t, _m in self.sent)
        self.assertIn("carol", joined)  # following, no follow-back
        self.assertNotIn("haris.secret@example.com", joined)

    def test_other_persons_archive_refused(self):
        bot.castle_register_account(USER, "instagram",
                                    "my.own", "bio_code")
        data = _archive_zip("someone.else")
        msg = {"chat": {"id": CHAT},
               "document": {"file_id": "F2",
                            "file_name": "x.zip",
                            "file_size": len(data)}}
        with mock.patch.object(bot, "download_app_bytes",
                               return_value=data):
            bot.castle_archive_intake(
                CHAT, USER, msg,
                {"step": "castle_await_archive", "tool": 0})
        self.assertIn("غير حسابك المسجل", self.sent[-1][1])
        self.assertIsNone(bot._castle_facts(USER))

    def test_declaration_admin_approval(self):
        with mock.patch.object(bot, "ADMIN_ID", 999104):
            bot.STATE[CHAT] = {"step": "castle_await_declaration",
                               "platform": "facebook",
                               "username": "haris.fb"}
            bot.castle_message_step(
                {"chat": {"id": CHAT}}, CHAT, USER, bot.STATE[CHAT],
                "أنا مالك حساب @haris.fb وأطلب تسجيله في القلعة")
            # admin notified
            admin_msgs = [t for c, t, _m in self.sent if c == 999104]
            self.assertTrue(admin_msgs)
            with bot.db() as conn:
                row = conn.execute(
                    "SELECT id FROM castle_pending"
                    " WHERE user_id=?", (USER,)).fetchone()
            pend_id = dict(row)["id"]
            # non-admin cannot approve
            bot.castle_callback(CHAT, USER,
                                f"castle:approve:{pend_id}")
            self.assertEqual(bot.castle_accounts(USER), [])
            bot.castle_callback(999104, 999104,
                                f"castle:approve:{pend_id}")
        accounts = bot.castle_accounts(USER)
        self.assertEqual(len(accounts), 1)
        self.assertEqual(accounts[0]["proof_method"],
                         "admin_approved")

    def test_text_tool_and_dashboard(self):
        bot.castle_run_tool(CHAT, USER, 21,
                            text="مدرب أمن سيبراني | عدن")
        self.assertTrue(self.sent[-1][1])
        bot.castle_register_account(USER, "instagram",
                                    "haris.test", "archive")
        bot.castle_run_tool(CHAT, USER, 50)
        self.assertIn("haris.test", self.sent[-1][1])

    def test_score_store_and_compare(self):
        bot.castle_register_account(USER, "instagram",
                                    "haris.test", "archive")
        data = _archive_zip()
        msg = {"chat": {"id": CHAT},
               "document": {"file_id": "F3",
                            "file_name": "x.zip",
                            "file_size": len(data)}}
        with mock.patch.object(bot, "download_app_bytes",
                               return_value=data):
            bot.castle_archive_intake(
                CHAT, USER, msg,
                {"step": "castle_await_archive", "tool": 41})
            bot.castle_run_tool(CHAT, USER, 41)
        checks = bot._castle_last_checks(USER, 2)
        self.assertEqual(len(checks), 2)
        bot.castle_run_tool(CHAT, USER, 49)
        self.assertTrue(self.sent[-1][1])

    def test_leak_radar_masks_email_in_db(self):
        bot.castle_register_account(USER, "instagram",
                                    "haris.test", "archive")
        with mock.patch.object(
                bot, "social_xon_check",
                return_value={"state": "clean", "names": [],
                              "count": 0}):
            bot.castle_run_tool(CHAT, USER, 45,
                                text="haris.secret@example.com")
        with bot.db() as conn:
            rows = conn.execute(
                "SELECT detail FROM castle_alerts WHERE user_id=?",
                (USER,)).fetchall()
        details = " ".join(dict(r)["detail"] for r in rows)
        self.assertNotIn("haris.secret@example.com", details)
        self.assertIn("ha…@example.com", details)

    def test_deploy_pins(self):
        dockerfile = open(os.path.join(ROOT, "Dockerfile"),
                          encoding="utf-8").read()
        for name in ("castle_archive.py", "castle_public.py",
                     "castle_media.py", "castle_core.py",
                     "tesseract-ocr-ara"):
            self.assertIn(name, dockerfile)
        req = open(os.path.join(ROOT, "requirements.txt"),
                   encoding="utf-8").read()
        self.assertIn("Pillow", req)


if __name__ == "__main__":
    unittest.main()
