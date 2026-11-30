import os, re, sys, tempfile, unittest
from unittest import mock

os.environ["SCAN_APPROVAL_SECRET"] = "test-approval-secret-at-least-32-bytes"
os.environ.setdefault("BOT_DB_PATH", os.path.join(tempfile.mkdtemp(), "test.db"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import bot

USER_A = 777001
USER_B = 777002


def _cleanup(*user_ids):
    with bot.db() as c:
        for uid in user_ids:
            c.execute("DELETE FROM training_progress WHERE user_id=?", (uid,))


def _callbacks(markup):
    return [btn["callback_data"] for row in markup["inline_keyboard"]
            for btn in row]


class ContentTests(unittest.TestCase):
    def test_ten_levels_complete(self):
        self.assertEqual(len(bot.TRAINING_LEVELS), 10)
        for item in bot.TRAINING_LEVELS:
            self.assertTrue(item["title"])
            self.assertTrue(item["goal"])
            self.assertTrue(item["concept"])
            self.assertTrue(item["commands"])

    def test_no_level_passwords_anywhere(self):
        # Level passwords are 32-char tokens; none may appear in the guide.
        blob = []
        for item in bot.TRAINING_LEVELS:
            blob += [item["title"], item["goal"], item["concept"]]
            blob += item["commands"]
        joined = "\n".join(blob)
        self.assertIsNone(re.search(r"[A-Za-z0-9]{32}", joined))
        self.assertNotIn("password you are looking for", joined)

    def test_level_text_renders(self):
        text = bot.training_level_text(0)
        self.assertIn("المستوى 0", text)
        self.assertIn("ssh", text)
        self.assertIn("لا ترسلها إلى البوت", text)
        text9 = bot.training_level_text(9)
        self.assertIn("strings", text9)

    def test_home_text_states_limits_and_public_entry(self):
        text = bot.training_home_text(USER_A)
        self.assertIn("bandit.labs.overthewire.org", text)
        self.assertIn("2220", text)
        self.assertIn("bandit0", text)
        self.assertIn("لا أتصل بخادم اللعبة", text)
        self.assertIn("لا أطلب", text)


class ProgressStoreTests(unittest.TestCase):
    def setUp(self):
        _cleanup(USER_A, USER_B)

    def tearDown(self):
        _cleanup(USER_A, USER_B)

    def test_default_zero(self):
        self.assertEqual(bot.training_get_level(USER_A), 0)
        self.assertEqual(bot.training_get_level(None), 0)

    def test_mark_done_advances(self):
        self.assertEqual(bot.training_mark_done(USER_A, 0), 1)
        self.assertEqual(bot.training_get_level(USER_A), 1)
        self.assertEqual(bot.training_mark_done(USER_A, 1), 2)

    def test_mark_done_never_regresses(self):
        bot.training_mark_done(USER_A, 4)
        self.assertEqual(bot.training_mark_done(USER_A, 1), 5)
        self.assertEqual(bot.training_get_level(USER_A), 5)

    def test_mark_done_caps_at_ten(self):
        self.assertEqual(bot.training_mark_done(USER_A, 9), 10)
        self.assertEqual(bot.training_mark_done(USER_A, 9), 10)

    def test_set_level_clamps_and_resets(self):
        self.assertEqual(bot.training_set_level(USER_A, 99), 10)
        self.assertEqual(bot.training_set_level(USER_A, -3), 0)
        bot.training_mark_done(USER_A, 3)
        self.assertEqual(bot.training_set_level(USER_A, 0), 0)

    def test_per_user_isolation(self):
        bot.training_mark_done(USER_A, 2)
        self.assertEqual(bot.training_get_level(USER_B), 0)
        self.assertEqual(bot.training_get_level(USER_A), 3)


class KeyboardTests(unittest.TestCase):
    def test_main_menu_has_training_button(self):
        self.assertIn("training", _callbacks(bot.MAIN_KB))

    def test_training_kb(self):
        data = _callbacks(bot.training_kb())
        self.assertIn("tr_levels", data)
        self.assertIn("tr_progress", data)
        self.assertIn("main_menu", data)

    def test_levels_kb_covers_all_levels(self):
        data = _callbacks(bot.training_levels_kb())
        for n in range(10):
            self.assertIn(f"tr_level:{n}", data)
        self.assertIn("training", data)

    def test_level_kb_has_done_button(self):
        data = _callbacks(bot.training_level_kb(3))
        self.assertIn("tr_done:3", data)
        self.assertIn("tr_levels", data)

    def test_progress_kb(self):
        data = _callbacks(bot.training_progress_kb(4))
        self.assertIn("tr_level:4", data)
        self.assertIn("tr_reset", data)
        done = _callbacks(bot.training_progress_kb(10))
        self.assertNotIn("tr_level:10", done)
        self.assertIn("tr_reset", done)


class HandlerTests(unittest.TestCase):
    def setUp(self):
        _cleanup(USER_A)
        self.sent = []

        def fake_send(chat_id, text, reply_markup=None):
            self.sent.append((chat_id, text, reply_markup))

        self._patchers = [
            mock.patch.object(bot, "send", fake_send),
            mock.patch.object(bot, "tg", lambda method, **kw: {"ok": True}),
            mock.patch.object(bot, "engine_call",
                              side_effect=AssertionError("network used")),
            mock.patch.object(bot.subprocess, "run",
                              side_effect=AssertionError("subprocess used")),
        ]
        for p in self._patchers:
            p.start()

    def tearDown(self):
        for p in self._patchers:
            p.stop()
        _cleanup(USER_A)

    def _cb(self, data, user_id=USER_A):
        bot.handle_callback({
            "id": "cb1", "data": data,
            "message": {"chat": {"id": 555}},
            "from": {"id": user_id, "username": "trainee"},
        })
        return self.sent[-1]

    def test_training_home(self):
        _, text, markup = self._cb("training")
        self.assertIn("ركن التدريب", text)
        self.assertIn("tr_levels", _callbacks(markup))

    def test_levels_list(self):
        _, text, markup = self._cb("tr_levels")
        self.assertIn("tr_level:9", _callbacks(markup))

    def test_level_detail(self):
        _, text, markup = self._cb("tr_level:2")
        self.assertIn("spaces in this filename", text)
        self.assertIn("tr_done:2", _callbacks(markup))

    def test_level_out_of_range(self):
        _, text, _ = self._cb("tr_level:42")
        self.assertIn("غير معروف", text)

    def test_done_flow_updates_progress(self):
        _, text, _ = self._cb("tr_done:0")
        self.assertIn("✅", text)
        self.assertEqual(bot.training_get_level(USER_A), 1)
        _, text, markup = self._cb("tr_progress")
        self.assertIn("أكملت 1 من 10", text)
        self.assertIn("tr_level:1", _callbacks(markup))

    def test_done_last_level(self):
        bot.training_set_level(USER_A, 9)
        _, text, _ = self._cb("tr_done:9")
        self.assertIn("🏆", text)
        self.assertEqual(bot.training_get_level(USER_A), 10)

    def test_reset(self):
        bot.training_mark_done(USER_A, 5)
        self._cb("tr_reset")
        self.assertEqual(bot.training_get_level(USER_A), 0)

    def test_main_menu(self):
        _, _, markup = self._cb("main_menu")
        self.assertIs(markup, bot.MAIN_KB)

    def test_training_command_message(self):
        with mock.patch.object(bot, "send") as send_mock:
            bot.handle_message({
                "chat": {"id": 555}, "from": {"id": USER_A},
                "text": "/training"})
        self.assertTrue(send_mock.called)
        self.assertIn("ركن التدريب", send_mock.call_args[0][1])


if __name__ == "__main__":
    unittest.main()
