"""Tests for bot v12.55 — «سباق الإصلاح» (/fixrace).

First-vs-latest comparison math over a recorded
3-snapshot series (2 fixed, 1 new, persistent
findings with exact first-seen dates, the oldest
persistent HIGH age line), the <2-snapshots
honesty (says how many exist and how to make
more), and the documented access rule: watch
owners and the admin only — a non-owner learns
nothing but «not in your radar».
"""
import os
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

import bot  # noqa: E402

OWNER, OTHER = 555501, 555502
CHAT = 777501
ADMIN = bot.ADMIN_ID

F_STAY_HIGH = {"category": "secrets",
               "host": "x.example",
               "severity": bot._SEV_HIGH,
               "title": "مفتاح قديم", "source": "a.js",
               "evidence": "e", "fix": "f"}
F_FIXED1 = {"category": "exposed",
            "host": "x.example",
            "severity": bot._SEV_HIGH,
            "title": "ملف .env", "source": "/.env",
            "evidence": "e", "fix": "f"}
F_FIXED2 = {"category": "headers",
            "host": "x.example",
            "severity": bot._SEV_MED,
            "title": "لا CSP", "source": "h",
            "evidence": "e", "fix": "f"}
F_MID = {"category": "headers", "host": "x.example",
         "severity": bot._SEV_LOW,
         "title": "لا HSTS", "source": "h",
         "evidence": "e", "fix": "f"}
F_NEW = {"category": "errors", "host": "x.example",
         "severity": bot._SEV_MED,
         "title": "تسرّب خطأ", "source": "e",
         "evidence": "e", "fix": "f"}


def build(score, findings):
    return {"score": score, "findings": findings}


def clean():
    with bot.db() as c:
        c.execute("DELETE FROM watches")
        c.execute("DELETE FROM watch_snapshots")


def seed_series():
    # t=1000: stay + fixed1 + fixed2 (score 50)
    bot.watch_snapshot_store(
        "x.example",
        build(50, [F_STAY_HIGH, F_FIXED1, F_FIXED2]),
        now=1000.0)
    # t=2000: stay + mid appears (score 70)
    bot.watch_snapshot_store(
        "x.example",
        build(70, [F_STAY_HIGH, F_MID]), now=2000.0)
    # t=3000: stay + mid + new (score 65)
    bot.watch_snapshot_store(
        "x.example",
        build(65, [F_STAY_HIGH, F_MID, F_NEW]),
        now=3000.0)


def own(uid=OWNER, domain="x.example"):
    with bot.db() as c:
        c.execute(
            "INSERT OR IGNORE INTO watches"
            " (user_id, domain, created_ts,"
            " interval_hours) VALUES (?,?,?,?)",
            (uid, domain, 900.0, 24.0))


class TestFixraceCompare(unittest.TestCase):

    def setUp(self):
        clean()
        seed_series()

    def test_compare_math(self):
        cmp_ = bot.fixrace_compare("x.example")
        self.assertEqual(cmp_["count"], 3)
        self.assertEqual(cmp_["score_delta"], 15)
        self.assertEqual(
            {f["title"] for f in cmp_["fixed"]},
            {"ملف .env", "لا CSP"})
        self.assertEqual(
            {f["title"] for f in cmp_["new"]},
            {"تسرّب خطأ"})
        pers = {f["title"]: f["since"]
                for f in cmp_["persistent"]}
        self.assertEqual(pers, {"مفتاح قديم": 1000.0,
                                "لا HSTS": 2000.0})
        self.assertEqual(cmp_["oldest_high"]["title"],
                         "مفتاح قديم")
        self.assertEqual(cmp_["oldest_high"]["since"],
                         1000.0)

    def test_card_exact_lines(self):
        own()
        card = bot.fixrace_card(OWNER, "x.example")
        self.assertIn("50 ← 65/100 (+15)", card)
        self.assertIn("أُصلح منذ أول لقطة (2)", card)
        self.assertIn("ظهر منذ أول لقطة (1)", card)
        self.assertIn("ما زال مفتوحاً (2)", card)
        self.assertIn("أقدم نتيجة عالية مستمرة", card)
        self.assertIn("مفتاح قديم", card)

    def test_fewer_than_two_snapshots(self):
        clean()
        bot.watch_snapshot_store(
            "x.example", build(50, [F_FIXED1]),
            now=1000.0)
        own()
        card = bot.fixrace_card(OWNER, "x.example")
        self.assertIn("توجد 1 لقطة", card)
        self.assertIn("/watchcheck", card)
        self.assertIsNone(
            bot.fixrace_compare("x.example"))

    def test_zero_snapshots_for_owner(self):
        clean()
        own()
        card = bot.fixrace_card(OWNER, "x.example")
        self.assertIn("توجد 0 لقطة", card)


class TestFixraceAccess(unittest.TestCase):

    def setUp(self):
        clean()
        seed_series()
        own()

    def test_non_owner_denied_without_leaks(self):
        card = bot.fixrace_card(OTHER, "x.example")
        self.assertIn("ليس في رادارك", card)
        self.assertNotIn("مفتاح قديم", card)
        self.assertNotIn("لقطة", card.split("—")[0])

    def test_admin_allowed(self):
        card = bot.fixrace_card(ADMIN, "x.example")
        self.assertIn("سباق الإصلاح", card)
        self.assertIn("مفتاح قديم", card)

    def test_second_owner_allowed(self):
        own(uid=OTHER)
        card = bot.fixrace_card(OTHER, "x.example")
        self.assertIn("سباق الإصلاح", card)


class TestFixraceHandlers(unittest.TestCase):

    def setUp(self):
        clean()
        seed_series()
        own()
        bot.STATE.pop(CHAT, None)
        self.sent = []
        self._send = bot.send
        self._send_long = bot.send_long
        bot.send = lambda cid, text, markup=None: \
            self.sent.append((cid, text, markup))
        bot.send_long = lambda cid, text, markup=None: \
            self.sent.append((cid, text, markup))

    def tearDown(self):
        bot.send = self._send
        bot.send_long = self._send_long

    def msg(self, text, uid=OWNER):
        return {"chat": {"id": CHAT},
                "from": {"id": uid}, "text": text}

    def test_inline_arg(self):
        bot.handle_message(self.msg("/fixrace x.example"))
        texts = [t for _c, t, _m in self.sent]
        self.assertTrue(any("سباق الإصلاح" in t
                            for t in texts))

    def test_prompt_then_state(self):
        bot.handle_message(self.msg("/fixrace"))
        self.assertEqual(bot.STATE[CHAT]["step"],
                         "fixrace_await_domain")
        self.sent.clear()
        bot.handle_message(self.msg("x.example"))
        texts = [t for _c, t, _m in self.sent]
        self.assertTrue(any("50 ← 65" in t
                            for t in texts))

    def test_button_sets_state(self):
        cb = {"id": "q1", "data": "fixrace_card",
              "from": {"id": OWNER},
              "message": {"chat": {"id": CHAT}}}
        with mock.patch.object(bot, "tg",
                               return_value={"ok": True}):
            bot.handle_callback(cb)
        self.assertEqual(bot.STATE[CHAT]["step"],
                         "fixrace_await_domain")

    def test_version_pin(self):
        self.assertEqual(bot.BOT_VERSION, "v12.100")


if __name__ == "__main__":
    unittest.main()
