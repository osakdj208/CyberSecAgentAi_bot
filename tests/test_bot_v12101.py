# -*- coding: utf-8 -*-
"""v12.101 — «🔴 الشبح الأحمر» (Soc3): the
owner-only Red Ghost tier over uploaded export
archives: gate, analyzer census, bleed/link/
reuse/sessions/recovery cards, red PDF."""
import io
import json
import os
import sys
import tempfile
import unittest
import zipfile
from unittest import mock

os.environ.setdefault(
    "BOT_DB_PATH",
    os.path.join(tempfile.mkdtemp(), "v12101.db"))
sys.path.insert(
    0, os.path.join(os.path.dirname(__file__), ".."))

import bot  # noqa: E402

ADMIN = 424242
OWNER_CHAT = ADMIN
OTHER = 989898
OTHER_CHAT = OTHER

OWNER_EMAIL = "red.owner.test@gmail.com"
OWNER_PHONE = "+967 777 123 456"
SECRET_PW = "synth-hunter2-value"
SECRET_KEY = "synth-api-key-value-1234"

RESULT_JSON = {
    "personal_information": {
        "user_id": 111, "first_name": "Red Owner"},
    "chats": {"list": [
        {"name": "Chat A", "type": "personal_chat",
         "id": 1, "messages": [
             {"id": 1, "type": "message",
              "date": "2021-05-01T10:00:00",
              "text": "hello " + OWNER_EMAIL},
             {"id": 2, "type": "message",
              "date": "2021-05-02T10:00:00",
              "text": "call me " + OWNER_PHONE},
             {"id": 3, "type": "message",
              "date": "2022-01-15T10:00:00",
              "text": "password: " + SECRET_PW}]},
        {"name": "Chat B", "type": "personal_chat",
         "id": 2, "messages": [
             {"id": 1, "type": "message",
              "date": "2023-03-03T10:00:00",
              "text": "again " + OWNER_EMAIL
                      + " and @redowner"},
             {"id": 2, "type": "message",
              "date": "2023-03-04T10:00:00",
              "text": "site https://sub.example-"
                      "corp.com/path and "
                      "@redowner"}]}]},
    "contacts": {"list": [{"first_name": "A"},
                          {"first_name": "B"}]},
}
SESSIONS_JSON = [
    {"ip_address": "185.22.10.9",
     "user_agent": "Android Telegram",
     "created_at": "2023-01-01T08:00:00",
     "location": "Sanaa"},
    {"ip_address": "185.22.10.9",
     "user_agent": "Android Telegram",
     "created_at": "2023-01-01T08:00:00",
     "location": "Sanaa"},
    {"ip_address": "91.5.100.20",
     "user_agent": "Windows Desktop",
     "created_at": "2024-06-01T09:30:00",
     "location": "Aden"},
]
RECOVERY_JSON = {
    "recovery_email": OWNER_EMAIL,
    "recovery_phone": OWNER_PHONE,
    "note": "mine",
}
NOTES_TXT = (
    "api_key: " + SECRET_KEY + "\n"
    "reach me via second@example.org or "
    "@redowner\n")


def fixture_zip_bytes():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        def add(name, data):
            info = zipfile.ZipInfo(
                name, date_time=(2022, 6, 15,
                                 12, 0, 0))
            zf.writestr(info, data)
        add("result.json",
            json.dumps(RESULT_JSON, indent=1))
        add("sessions.json",
            json.dumps(SESSIONS_JSON, indent=1))
        add("recovery.json",
            json.dumps(RECOVERY_JSON, indent=1))
        add("notes.txt", NOTES_TXT)
        add("photos/photo_1.jpg",
            b"\xff\xd8\xff" + b"\x00" * 32)
        add("video.mp4", b"\x00" * 64)
    return buf.getvalue()


def xon_stub(url, limit=None):
    if "red.owner.test" in url:
        return (200, json.dumps(
            {"breaches": [["SynthBreachDB",
                           "OtherLeak"]]}))
    return (200, json.dumps(
        {"Error": "Not found"}))


def analyze_fixture():
    return bot.redghost_analyze_bytes(
        fixture_zip_bytes(), "export.zip",
        xon_fetch=xon_stub)


class TestGateUnit(unittest.TestCase):
    def test_owner_predicate(self):
        with mock.patch.object(bot, "ADMIN_ID",
                               ADMIN):
            self.assertTrue(
                bot._redghost_owner(ADMIN))
            self.assertFalse(
                bot._redghost_owner(OTHER))
            self.assertFalse(
                bot._redghost_owner(None))
        with mock.patch.object(bot, "ADMIN_ID", 0):
            self.assertFalse(
                bot._redghost_owner(0))
            self.assertFalse(
                bot._redghost_owner(ADMIN))


class TestAnalyzer(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.facts = analyze_fixture()

    def test_census_exact(self):
        f = self.facts
        self.assertEqual(f["platform"], "Telegram")
        self.assertEqual(f["total_files"], 6)
        self.assertEqual(f["chats"], 2)
        self.assertEqual(f["messages"], 5)
        self.assertEqual(f["contacts"], 2)
        self.assertEqual(f["media_files"], 2)
        self.assertEqual(f["by_kind"]["صور"], 1)
        self.assertEqual(f["by_kind"]["فيديو"], 1)
        self.assertEqual(
            f["by_kind"]["بيانات ونصوص"], 4)
        self.assertEqual(f["date_min"],
                         "2021-05-01")
        self.assertEqual(f["date_max"],
                         "2024-06-01")

    def test_identifiers_exact(self):
        f = self.facts
        self.assertEqual(f["emails_total"], 2)
        self.assertEqual(
            f["emails"][0],
            {"v": "re…@gmail.com", "n": 3})
        self.assertEqual(f["phones_total"], 1)
        self.assertEqual(
            f["phones"][0],
            {"v": "+•••56", "n": 2})
        self.assertEqual(f["handles_total"], 1)
        self.assertEqual(
            f["handles"][0],
            {"v": "@redowner", "n": 3})
        self.assertEqual(
            f["domains"],
            [{"v": "sub.example-corp.com",
              "n": 1}])
        self.assertEqual(f["ips_total"], 2)
        self.assertEqual(
            sorted(f["ips"]), ["185.•••", "91.•••"])

    def test_cred_inventory_counts_only(self):
        self.assertEqual(
            self.facts["cred"],
            {"password": 1, "api_key": 1,
             "token": 0})

    def test_sessions_exact(self):
        f = self.facts
        self.assertEqual(f["sessions_total"], 2)
        self.assertEqual(f["session_devices"], 2)
        self.assertEqual(f["session_places"],
                         ["Aden", "Sanaa"])
        first = f["sessions"][0]
        self.assertEqual(first["ip"], "185.•••")
        self.assertEqual(first["date"],
                         "2023-01-01")
        self.assertEqual(first["device"],
                         "Android Telegram")

    def test_recovery_exact(self):
        f = self.facts
        self.assertEqual(f["recovery_emails"],
                         ["re…@gmail.com"])
        self.assertEqual(f["recovery_phones"],
                         ["+•••56"])

    def test_breach_leg(self):
        br = self.facts["breaches"]
        self.assertEqual(
            br["re…@gmail.com"]["state"],
            "breached")
        self.assertEqual(
            br["re…@gmail.com"]["count"], 2)
        self.assertEqual(
            br["re…@gmail.com"]["names"],
            ["SynthBreachDB", "OtherLeak"])
        self.assertEqual(
            br["se…@example.org"]["state"],
            "clean")

    def test_facts_carry_no_raw_values(self):
        blob = json.dumps(self.facts,
                          ensure_ascii=False)
        for raw in (OWNER_EMAIL, "second@example",
                    "777 123", "967777123456",
                    SECRET_PW, SECRET_KEY,
                    "185.22", "91.5.100"):
            self.assertNotIn(raw, blob)

    def test_single_json_file(self):
        data = json.dumps(RESULT_JSON).encode()
        f = bot.redghost_analyze_bytes(
            data, "result.json", xon_fetch=xon_stub)
        self.assertEqual(f["platform"], "Telegram")
        self.assertEqual(f["total_files"], 1)
        self.assertEqual(f["chats"], 2)
        self.assertEqual(f["messages"], 5)

    def test_plain_text_file(self):
        f = bot.redghost_analyze_bytes(
            "hello @someone".encode(), "note.txt",
            xon_fetch=xon_stub)
        self.assertEqual(f["platform"], "غير معروف")
        self.assertEqual(f["handles_total"], 1)

    def test_fake_zip_rejected(self):
        with self.assertRaises(ValueError):
            bot.redghost_analyze_bytes(
                b"not a zip at all", "x.zip",
                xon_fetch=xon_stub)


class TestCards(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.facts = analyze_fixture()
        cls.cards = {
            "archive": bot.redghost_archive_card(
                cls.facts),
            "bleed": bot.redghost_bleed_card(
                cls.facts),
            "link": bot.redghost_link_card(
                cls.facts),
            "reuse": bot.redghost_reuse_card(
                cls.facts),
            "sessions": bot.redghost_sessions_card(
                cls.facts),
            "recovery": bot.redghost_recovery_card(
                cls.facts),
        }

    def test_no_card_leaks_raw_values(self):
        for name, card in self.cards.items():
            for raw in (OWNER_EMAIL, "777 123",
                        SECRET_PW, SECRET_KEY,
                        "185.22"):
                self.assertNotIn(
                    raw, card, f"{name} leaked {raw}")

    def test_archive_card(self):
        card = self.cards["archive"]
        self.assertIn("Telegram", card)
        self.assertIn("محادثات 2", card)
        self.assertIn("رسائل 5", card)
        self.assertIn("جهات اتصال 2", card)

    def test_bleed_card(self):
        card = self.cards["bleed"]
        self.assertIn("عناوين بريد فريدة: 2", card)
        self.assertIn(
            "أسطر بيانات اعتماد الشكل: 2", card)
        self.assertIn("سجلّات جلسات / دخول: 2",
                      card)

    def test_link_card(self):
        card = self.cards["link"]
        self.assertIn("المحور: re…@gmail.com", card)
        self.assertIn("تسرّباً معروفاً", card)
        self.assertIn("حلقة الاسترداد هي المحور",
                      card)

    def test_reuse_card(self):
        card = self.cards["reuse"]
        self.assertIn("أُعيد استعماله 3 مرة", card)
        self.assertIn("SynthBreachDB", card)
        self.assertIn("لم يظهر في قاعدة", card)

    def test_sessions_card(self):
        card = self.cards["sessions"]
        self.assertIn("185.•••", card)
        self.assertIn("أجهزة مختلفة: 2", card)
        self.assertIn("الجولة الموجَّهة", card)

    def test_recovery_card(self):
        card = self.cards["recovery"]
        self.assertEqual(
            card.count("نقطة سقوط واحدة"), 2)
        self.assertNotIn("بريد الاسترداد مستقل",
                         card)


class TestPdf(unittest.TestCase):
    def test_pdf_valid(self):
        data = bot._red_pdf_render(
            analyze_fixture())
        self.assertTrue(data.startswith(b"%PDF"))
        self.assertGreater(len(data), 2000)


class HandlerBase(unittest.TestCase):
    def setUp(self):
        bot.STATE.clear()
        self.sent = []
        self.docs = []
        patchers = [
            mock.patch.object(bot, "ADMIN_ID",
                              ADMIN),
            mock.patch.object(bot, "send",
                              self._send),
            mock.patch.object(bot, "send_long",
                              self._send),
            mock.patch.object(bot, "tg",
                              lambda *a, **k:
                              {"ok": True}),
            mock.patch.object(
                bot, "send_document",
                lambda chat_id, filename, data,
                caption=None: self.docs.append(
                    (chat_id, filename, data,
                     caption))),
        ]
        for p in patchers:
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(bot.STATE.clear)

    def _send(self, chat_id, text,
              reply_markup=None):
        self.sent.append((chat_id, text))

    def msg(self, user_id, text=None, doc=None):
        m = {"chat": {"id": user_id},
             "from": {"id": user_id}}
        if text is not None:
            m["text"] = text
        if doc is not None:
            m["document"] = doc
        return m

    def texts(self):
        return [t for _c, t in self.sent]


class TestGateHandlers(HandlerBase):
    COMMANDS = ["/redghost", "/redarchive",
                "/redbleed", "/redlink",
                "/redreuse", "/redsessions",
                "/redrecovery", "/redreport"]

    def test_non_owner_refused_everywhere(self):
        for cmd in self.COMMANDS:
            self.sent.clear()
            bot.STATE.clear()
            bot.handle_message(
                self.msg(OTHER, text=cmd))
            joined = "\n".join(self.texts())
            self.assertIn("لمالك البوت فقط",
                          joined, cmd)
            self.assertNotIn(OTHER_CHAT, bot.STATE,
                             cmd)

    def test_non_owner_callback_refused(self):
        cb = {"id": "1", "data": "redghost_family",
              "from": {"id": OTHER},
              "message": {"chat": {"id": OTHER}}}
        bot.handle_callback(cb)
        self.assertIn("لمالك البوت فقط",
                      "\n".join(self.texts()))
        self.assertNotIn(OTHER_CHAT, bot.STATE)

    def test_forged_state_download_never_called(self):
        bot.STATE[OTHER_CHAT] = {
            "step": "redghost_await_archive"}
        dl = mock.Mock(
            side_effect=AssertionError("called"))
        with mock.patch.object(
                bot, "download_app_bytes", dl):
            bot.handle_message(self.msg(
                OTHER,
                doc={"file_id": "F1",
                     "file_name": "export.zip",
                     "file_size": 10}))
        self.assertEqual(dl.call_count, 0)
        self.assertIn("لمالك البوت فقط",
                      "\n".join(self.texts()))
        self.assertNotIn(OTHER_CHAT, bot.STATE)


class TestOwnerFlow(HandlerBase):
    def setUp(self):
        super().setUp()
        self.mkstemp_paths = []
        real_mkstemp = tempfile.mkstemp

        def tracking_mkstemp(*a, **k):
            fd, path = real_mkstemp(*a, **k)
            self.mkstemp_paths.append(path)
            return fd, path
        p = mock.patch("tempfile.mkstemp",
                       tracking_mkstemp)
        p.start()
        self.addCleanup(p.stop)
        p2 = mock.patch.object(bot, "_social_fetch",
                               xon_stub)
        p2.start()
        self.addCleanup(p2.stop)

    def _upload(self, data, name="export.zip"):
        with mock.patch.object(
                bot, "download_app_bytes",
                return_value=data):
            bot.handle_message(self.msg(
                ADMIN,
                doc={"file_id": "F1",
                     "file_name": name,
                     "file_size": len(data)}))

    def test_full_owner_flow(self):
        bot.handle_message(
            self.msg(ADMIN, text="/redarchive"))
        self.assertEqual(
            bot.STATE[OWNER_CHAT]["step"],
            "redghost_await_archive")
        self.assertIn("محلّل الأرشيف",
                      "\n".join(self.texts()))
        self._upload(fixture_zip_bytes())
        st = bot.STATE[OWNER_CHAT]
        self.assertEqual(st["step"],
                         "redghost_session")
        self.assertEqual(
            st["facts"]["platform"], "Telegram")
        for path in self.mkstemp_paths:
            self.assertFalse(
                os.path.exists(path), path)
        self.sent.clear()
        bot.handle_message(
            self.msg(ADMIN, text="/redbleed"))
        self.assertIn("جرد النزيف",
                      "\n".join(self.texts()))
        bot.handle_message(
            self.msg(ADMIN, text="/redreport"))
        self.assertEqual(len(self.docs), 1)
        _chat, fname, data, _cap = self.docs[0]
        self.assertTrue(fname.endswith(".pdf"))
        self.assertTrue(data.startswith(b"%PDF"))

    def test_owner_home_and_callback(self):
        bot.handle_message(
            self.msg(ADMIN, text="/redghost"))
        self.assertIn("الشبح الأحمر",
                      "\n".join(self.texts()))
        self.assertIn("/redarchive",
                      "\n".join(self.texts()))
        cb = {"id": "2", "data": "redghost_family",
              "from": {"id": ADMIN},
              "message": {"chat": {"id": ADMIN}}}
        bot.handle_callback(cb)
        self.assertIn("/redreport",
                      "\n".join(self.texts()))

    def test_tool_without_session_prompts(self):
        bot.handle_message(
            self.msg(ADMIN, text="/redbleed"))
        self.assertIn("لا جلسة حمراء بعد",
                      "\n".join(self.texts()))
        self.assertEqual(
            bot.STATE[OWNER_CHAT]["step"],
            "redghost_await_archive")

    def test_text_instead_of_document(self):
        bot.handle_message(
            self.msg(ADMIN, text="/redarchive"))
        self.sent.clear()
        bot.handle_message(
            self.msg(ADMIN, text="hello"))
        self.assertIn("أرسل ملف التصدير",
                      "\n".join(self.texts()))
        self.assertEqual(
            bot.STATE[OWNER_CHAT]["step"],
            "redghost_await_archive")

    def test_corrupt_zip_keeps_step_and_deletes(self):
        bot.handle_message(
            self.msg(ADMIN, text="/redarchive"))
        self.sent.clear()
        self._upload(b"garbage bytes",
                     name="broken.zip")
        self.assertIn("ليس أرشيف ZIP صالحاً",
                      "\n".join(self.texts()))
        self.assertEqual(
            bot.STATE[OWNER_CHAT]["step"],
            "redghost_await_archive")
        for path in self.mkstemp_paths:
            self.assertFalse(
                os.path.exists(path), path)


class TestWiring(unittest.TestCase):
    def test_version(self):
        self.assertEqual(bot.BOT_VERSION,
                         "v12.101")

    def test_catalog_item(self):
        self.assertIn("(102)", bot.CATALOG_NOTE)
        self.assertIn("الشبح الأحمر",
                      bot.CATALOG_NOTE)

    def test_keyboard_button(self):
        blob = json.dumps(bot.MAIN_KB,
                          ensure_ascii=False,
                          default=str)
        self.assertIn("🔴 الشبح الأحمر", blob)
        self.assertIn("redghost_family", blob)

    def test_new_region_never_asks_secrets(self):
        src = open(os.path.join(
            os.path.dirname(__file__), "..",
            "bot.py"), encoding="utf-8").read()
        start = src.index(
            "الشبح الأحمر» "
            "(bot v12.101)")
        end = src.index("v12.60", start)
        region = src[start:end]
        for bad in ("أرسل كلمة المرور",
                    "أدخل كلمة المرور",
                    "شارك كلمة المرور",
                    "رمز الجلسة",
                    "كود التحقق",
                    "رمز التحقق",
                    "كلمة مرور حسابك"):
            self.assertNotIn(bad, region)
        self.assertIn(
            "NEVER asks for a password", region)


if __name__ == "__main__":
    unittest.main()
