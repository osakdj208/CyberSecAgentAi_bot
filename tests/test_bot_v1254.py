"""Tests for bot v12.54 — «لوحة الشرف» (/leaderboard).

Aggregation over seeded training_progress rows
through the production adapter: the published
points rule exact (lesson 10, quiz best = value,
Bandit level 5), only real achievements appear
(all-zero users excluded), ties break by earliest
activity, the empty board states its honesty, and
the handler + training-menu button flows.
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

CHAT = 777401
U1, U2, U3, U4 = 555401, 555402, 555403, 555404


def seed(uid, game, level, ts):
    with bot.db() as c:
        c.execute(
            "INSERT OR REPLACE INTO training_progress"
            " (user_id, game, level, updated_at)"
            " VALUES (?,?,?,?)", (uid, game, level, ts))


def clean():
    with bot.db() as c:
        c.execute("DELETE FROM training_progress")


class TestLeaderboard(unittest.TestCase):

    def setUp(self):
        clean()

    def test_points_math_and_order(self):
        # U1: academy 8 (80) + quiz 10 (10) + bandit 1 (5) = 95
        seed(U1, "academy", 8, 300.0)
        seed(U1, "quiz", 10, 310.0)
        seed(U1, "bandit", 1, 320.0)
        # U2: academy 5 (50) + quiz 7 (7) = 57
        seed(U2, "academy", 5, 100.0)
        seed(U2, "quiz", 7, 110.0)
        # U3: bandit 3 (15)
        seed(U3, "bandit", 3, 200.0)
        board = bot.leaderboard_rows()
        self.assertEqual([u["user_id"] for u in board],
                         [U1, U2, U3])
        self.assertEqual([u["points"] for u in board],
                         [95, 57, 15])
        self.assertEqual(board[0]["academy"], 8)
        self.assertEqual(board[0]["quiz"], 10)
        self.assertEqual(board[0]["bandit"], 1)

    def test_zero_activity_excluded(self):
        seed(U4, "academy", 0, 100.0)
        seed(U4, "quiz", 0, 100.0)
        self.assertEqual(bot.leaderboard_rows(), [])
        card = bot.leaderboard_card()
        self.assertIn("لا نشاط مسجلاً بعد", card)

    def test_empty_board_honest(self):
        card = bot.leaderboard_card()
        self.assertIn("لا نشاط مسجلاً بعد", card)
        self.assertIn("قاعدة النقاط", card)

    def test_tie_breaks_by_earliest_activity(self):
        # both 20 points; U2 started earlier
        seed(U1, "academy", 2, 500.0)
        seed(U2, "bandit", 4, 100.0)
        board = bot.leaderboard_rows()
        self.assertEqual([u["user_id"] for u in board],
                         [U2, U1])

    def test_card_contents(self):
        seed(U1, "academy", 8, 300.0)
        seed(U1, "quiz", 10, 310.0)
        seed(U1, "bandit", 1, 320.0)
        card = bot.leaderboard_card(viewer_id=U1)
        self.assertIn("🥇", card)
        self.assertIn("95 نقطة", card)
        self.assertIn("(أنت)", card)
        self.assertIn("منهج 8/8", card)
        self.assertIn("اختبار 10/10", card)
        self.assertNotIn(str(U1), card)
        # a different viewer sees no (أنت) on U1's row
        card2 = bot.leaderboard_card(viewer_id=U2)
        self.assertNotIn("(أنت)", card2)

    def test_unknown_games_ignored(self):
        seed(U1, "some_future_game", 99, 100.0)
        self.assertEqual(bot.leaderboard_rows(), [])


class TestLeaderboardHandlers(unittest.TestCase):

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
        seed(U1, "academy", 3, 100.0)
        msg = {"chat": {"id": CHAT},
               "from": {"id": U1},
               "text": "/leaderboard"}
        bot.handle_message(msg)
        texts = [t for _c, t, _m in self.sent]
        self.assertTrue(any("لوحة الشرف" in t
                            and "30 نقطة" in t
                            for t in texts))

    def test_training_menu_has_button(self):
        flat = [d for row in
                bot.training_kb()["inline_keyboard"]
                for b in row
                for d in [b["callback_data"]]]
        self.assertIn("leaderboard_card", flat)

    def test_callback_flow(self):
        seed(U1, "quiz", 9, 100.0)
        cb = {"id": "q1", "data": "leaderboard_card",
              "from": {"id": U1},
              "message": {"chat": {"id": CHAT}}}
        with mock.patch.object(bot, "tg",
                               return_value={"ok": True}):
            bot.handle_callback(cb)
        texts = [t for _c, t, _m in self.sent]
        self.assertTrue(any("9 نقطة" in t
                            for t in texts))

    def test_version_pin(self):
        self.assertEqual(bot.BOT_VERSION, "v12.101")


if __name__ == "__main__":
    unittest.main()
