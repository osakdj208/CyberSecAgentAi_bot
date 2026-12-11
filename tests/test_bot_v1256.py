"""Tests for bot v12.56 — «وضعي الآن» (/status).

Every number on the card comes from a seeded
adapter row: storage line from the live backend
fact, watches with last check + last diff
summary, shield submission counts by status,
training levels, scan-request counts (the table
carries user_id) with a status breakdown, the
honest zero-state card for a fresh user, and the
admin's two extra global lines.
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

USER, FRESH = 555601, 555602
CHAT = 777601
ADMIN = bot.ADMIN_ID

F_A = {"category": "exposed", "host": "x.example",
       "severity": bot._SEV_HIGH, "title": "ملف .env",
       "source": "/.env", "evidence": "e", "fix": "f"}
F_B = {"category": "headers", "host": "x.example",
       "severity": bot._SEV_MED, "title": "لا CSP",
       "source": "h", "evidence": "e", "fix": "f"}


def clean():
    with bot.db() as c:
        for t in ("watches", "watch_snapshots",
                  "shield_reports", "shield_entries",
                  "training_progress", "scan_requests"):
            c.execute(f"DELETE FROM {t}")


def seed_user():
    with bot.db() as c:
        c.execute(
            "INSERT INTO watches (user_id, domain,"
            " created_ts, interval_hours)"
            " VALUES (?,?,?,?)",
            (USER, "x.example", 900.0, 24.0))
        c.execute(
            "INSERT INTO watches (user_id, domain,"
            " created_ts, interval_hours)"
            " VALUES (?,?,?,?)",
            (USER, "y.example", 900.0, 24.0))
    # x.example: two snapshots, one finding resolved
    bot.watch_snapshot_store(
        "x.example", {"score": 50,
                      "findings": [F_A, F_B]}, now=1000.0)
    bot.watch_snapshot_store(
        "x.example", {"score": 65,
                      "findings": [F_B]}, now=2000.0)
    # y.example: baseline only
    bot.watch_snapshot_store(
        "y.example", {"score": 90, "findings": []},
        now=1500.0)
    # shield: 1 pending, 1 approved, 1 rejected
    bot.shield_submit(USER, "https://a.example/1",
                      now=100.0)
    rid, _ = bot.shield_submit(
        USER, "https://a.example/2", now=100.0)
    bot.shield_decide(rid, True, now=200.0)
    rid, _ = bot.shield_submit(
        USER, "https://a.example/3", now=100.0)
    bot.shield_decide(rid, False, now=200.0)
    # training
    bot.training_set_level(USER, 5, "academy")
    bot.training_set_level(USER, 7, "quiz")
    bot.training_set_level(USER, 2, "bandit")
    # scan requests: 2 completed, 1 pending
    with bot.db() as c:
        for i, st in enumerate(
                ("completed", "completed", "pending")):
            c.execute(
                "INSERT INTO scan_requests (id,"
                " user_id, ip, status, created_at)"
                " VALUES (?,?,?,?,?)",
                (f"req{i}", USER, "203.0.113.1", st,
                 1000.0 + i))


class TestStatus(unittest.TestCase):

    def setUp(self):
        clean()
        seed_user()

    def test_collect_exact(self):
        d = bot.status_collect(USER)
        self.assertEqual(d["backend"], "sqlite")
        self.assertEqual(len(d["watches"]), 2)
        wx = [w for w in d["watches"]
              if w["domain"] == "x.example"][0]
        self.assertEqual(wx["snapshots"], 2)
        self.assertEqual(wx["last_score"], 65)
        self.assertEqual(
            len(wx["diff"]["resolved"]), 1)
        self.assertEqual(len(wx["diff"]["added"]), 0)
        wy = [w for w in d["watches"]
              if w["domain"] == "y.example"][0]
        self.assertEqual(wy["snapshots"], 1)
        self.assertIsNone(wy["diff"])
        self.assertEqual(d["shield"],
                         {"pending": 1, "approved": 1,
                          "rejected": 1})
        self.assertEqual(d["academy"], 5)
        self.assertEqual(d["quiz"], 7)
        self.assertEqual(d["bandit"], 2)
        self.assertEqual(d["requests_total"], 3)
        self.assertEqual(d["requests_by_status"],
                         {"completed": 2, "pending": 1})
        self.assertNotIn("admin", d)

    def test_card_lines(self):
        card = bot.status_card(USER)
        self.assertIn("التخزين: محلي مؤقت", card)
        self.assertIn("راداري: 2 نطاقات", card)
        self.assertIn("الدرجة 65/100", card)
        self.assertIn("0 جديدة، 1 اختفت", card)
        self.assertIn("لقطة أساس واحدة", card)
        self.assertIn("معلّقة 1، معتمدة 1، مرفوضة 1",
                      card)
        self.assertIn("منهج 5/8", card)
        self.assertIn("أفضل اختبار 7/10", card)
        self.assertIn("طلبات فحصي: 3", card)
        self.assertIn("completed: 2", card)

    def test_zero_state(self):
        card = bot.status_card(FRESH)
        self.assertIn("راداري: 0 نطاقات", card)
        self.assertIn("معلّقة 0، معتمدة 0، مرفوضة 0",
                      card)
        self.assertIn("منهج 0/8", card)
        self.assertIn("طلبات فحصي: 0", card)

    def test_admin_extra_lines(self):
        d = bot.status_collect(ADMIN)
        self.assertIn("admin", d)
        # the seeded user's pending report + the
        # two watches are the global facts
        self.assertEqual(d["admin"]["pending_shield"],
                         1)
        self.assertEqual(d["admin"]["total_watches"],
                         2)
        card = bot.status_card(ADMIN)
        self.assertIn("بلاغات درع بانتظار قرارك 1",
                      card)
        self.assertIn("كل نطاقات الرادار عند "
                      "المستخدمين 2", card)


class TestStatusHandlers(unittest.TestCase):

    def setUp(self):
        clean()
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

    def test_command_flow(self):
        msg = {"chat": {"id": CHAT},
               "from": {"id": FRESH},
               "text": "/status"}
        bot.handle_message(msg)
        texts = [t for _c, t, _m in self.sent]
        self.assertTrue(any("وضعي الآن" in t
                            for t in texts))

    def test_button_flow(self):
        cb = {"id": "q1", "data": "status_card",
              "from": {"id": FRESH},
              "message": {"chat": {"id": CHAT}}}
        with mock.patch.object(bot, "tg",
                               return_value={"ok": True}):
            bot.handle_callback(cb)
        texts = [t for _c, t, _m in self.sent]
        self.assertTrue(any("وضعي الآن" in t
                            for t in texts))

    def test_version_pin(self):
        self.assertEqual(bot.BOT_VERSION, "v12.103")


if __name__ == "__main__":
    unittest.main()
