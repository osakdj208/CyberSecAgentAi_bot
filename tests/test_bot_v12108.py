"""Tests for bot v12.108 — measured cards, no filler.

Mohammed's live verdict on v12.107: cards were «كلام فقط» with
button questions and generic plans. Acceptance now: white wing
alone and red wing alone each run complete from one link, every
card carries a measured value + source, and the filler phrases
are gone from the castle/investigator code.
"""
import os
import re
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("ENGINE_API_TOKEN", "test")
os.environ.setdefault("SCAN_APPROVAL_SECRET", "s" * 40)
_fd, _DB = tempfile.mkstemp(suffix=".sqlite3")
os.close(_fd)
os.environ["BOT_DB_PATH"] = _DB
os.environ.pop("DATABASE_URL", None)

import bot  # noqa: E402
import castle2 as c2  # noqa: E402
import investigator as inv  # noqa: E402

CHAT = 777108
USER = 555308
ROOT = os.path.join(os.path.dirname(__file__), "..")
FORBIDDEN = ("لم تُجب", "أجب بالأزرار", "تعميق اختياري",
             "لا يظهر من رابط")

BLOCKED_PUBLIC = {
    "state": "unknown", "name": "", "bio": "", "texts": [],
    "captions": [], "profile": {},
    "contacts": {"emails": [], "masked": [], "phone": False},
    "email_masked": "", "xon": None,
    "leaks": {"typed": 0, "plain": 0},
    "bio_links": [],
    "fingerprint": {"x": "found", "tiktok": "found",
                    "facebook": "not_found", "github": "unknown"},
    "similar": [{"handle": "m2e0__", "state": "unknown"},
                {"handle": "m2e0_1", "state": "found"}],
    "http_status": 400, "source": "محرك فحص الحساب العام /social",
    "avatar": {},
    "username_analysis": bot._username_analysis("m2e0_"),
    "url": "https://www.instagram.com/m2e0_",
    "platform": "instagram", "username": "m2e0_",
}
ACCOUNT = {"id": "a1", "platform": "instagram",
           "username": "m2e0_"}


def _ctx(public=BLOCKED_PUBLIC):
    return {"account": dict(ACCOUNT), "summary": None,
            "prev": None, "answers": {}, "public": public,
            "now": 1797392000.0}


class MeasuredCards(unittest.TestCase):
    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.109")

    def test_white_and_red_each_measured_no_filler(self):
        for wing, lo, hi in (("white", 1, 25), ("red", 26, 50)):
            for no in range(lo, hi + 1):
                card = c2.tool_result(no, _ctx())["card"]
                self.assertIn("📏 مقاس", card, (wing, no))
                self.assertTrue(re.search(r"\d", card), (wing, no))
                for bad in FORBIDDEN:
                    self.assertNotIn(bad, card, (wing, no, bad))
                self.assertNotIn("؟", card, (wing, no))

    def test_castle1_link_cards_measured(self):
        for no in (1, 8, 12, 24, 35, 41, 42, 48, 50):
            card = bot._castle_link_card(no, ACCOUNT, {},
                                         BLOCKED_PUBLIC)
            self.assertIn("📏 مقاس", card, no)
            self.assertIn("HTTP 400", card, no)
            self.assertIn("tiktok", card, no)
            for bad in FORBIDDEN:
                self.assertNotIn(bad, card, (no, bad))

    def test_investigator_cards_measured(self):
        findings = inv.analyze(
            {"platform": "instagram", "username": "m2e0_",
             "url": "https://www.instagram.com/m2e0_"},
            public=BLOCKED_PUBLIC, reference=None,
            reference_public=None, link_results=[])
        for no in range(1, 11):
            card = inv.tool_card(
                no, {"findings": findings, "cases": []})["card"]
            self.assertTrue(re.search(r"\d", card), no)
            for bad in FORBIDDEN:
                self.assertNotIn(bad, card, (no, bad))

    def test_filler_gone_from_castle_code(self):
        for name in ("castle2.py", "investigator.py",
                     "castle_public.py", "castle_core.py",
                     "castle_archive.py", "castle_media.py"):
            text = open(os.path.join(ROOT, name),
                        encoding="utf-8").read()
            for bad in FORBIDDEN:
                self.assertNotIn(bad, text, (name, bad))

    def test_home_ui_simple_when_registered(self):
        bot.castle_register_account(USER, "instagram", "m2e0_",
                                    "self_declared_link")
        captured = []
        with mock.patch.object(
                bot, "send",
                lambda c, t, kb=None: captured.append((t, kb))):
            bot.castle2_home(CHAT, USER)
            bot.castle_home(CHAT, USER)
        for text, kb in captured:
            self.assertLessEqual(len(text.splitlines()), 2, text)
            labels = [b.get("text", "")
                      for row in (kb or {}).get("inline_keyboard", [])
                      for b in row]
            joined = " | ".join(labels)
            self.assertNotIn("تسجيل حسابي", joined)
            self.assertNotIn("أرشيفي", joined)
            self.assertIn("تغيير الحساب", joined)
        self.assertIn("حسابك: @m2e0_", captured[0][0])
        # 100 = 50 + 50 clarity, both directions
        self.assertIn("50 من المئة", captured[0][0])
        self.assertIn("القلعة الأولى", captured[0][0])
        self.assertIn("50 من المئة", captured[1][0])
        self.assertIn("القلعة الثانية", captured[1][0])
        cbs = [b.get("callback_data", "")
               for _t, kb in captured
               for row in (kb or {}).get("inline_keyboard", [])
               for b in row]
        self.assertIn("castle:home", cbs)
        self.assertIn("castle2:home", cbs)

    def test_wing_buttons_and_scan(self):
        sent = []
        bot.castle_register_account(USER, "instagram", "m2e0_",
                                    "self_declared_link")
        with mock.patch.object(
                bot, "send",
                lambda c, t, kb=None: sent.append(t)), \
                mock.patch.object(
                    bot, "send_long",
                    lambda c, t, kb=None: sent.append(t)), \
                mock.patch.object(bot, "send_document",
                                  lambda *a, **k: None), \
                mock.patch.object(bot, "_castle2_public",
                                  return_value=BLOCKED_PUBLIC):
            bot.castle2_home(CHAT, USER)
            home = "\n".join(sent)
            bot.castle2_wing_scan(CHAT, USER, "white")
            white = "\n".join(sent)
            sent.clear()
            bot.castle2_wing_scan(CHAT, USER, "red")
            red = "\n".join(sent)
        self.assertIn("25/25", white)
        self.assertIn("25/25", red)
        for bad in FORBIDDEN:
            self.assertNotIn(bad, white)
            self.assertNotIn(bad, red)


if __name__ == "__main__":
    unittest.main()
