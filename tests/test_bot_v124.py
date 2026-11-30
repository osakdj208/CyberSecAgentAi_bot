import os, re, sqlite3, sys, tempfile, time, unittest
from unittest import mock

os.environ["SCAN_APPROVAL_SECRET"] = "test-approval-secret-at-least-32-bytes"
os.environ.setdefault("BOT_DB_PATH", os.path.join(tempfile.mkdtemp(), "test.db"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import bot

USER_A = 888001
USER_B = 888002

REQUIRED_COMMANDS = [
    "ls", "cd", "pwd", "cat", "less", "head", "tail", "grep", "find",
    "file", "du", "sort", "uniq", "strings", "base64", "chmod", "ssh",
    "scp", "nc", "curl", "tar", "gzip", "xxd", "tr", "wc", "history",
    "man", "echo", "mkdir", "cp", "mv", "rm",
]


def _cleanup(*user_ids):
    with bot.db() as c:
        for uid in user_ids:
            c.execute("DELETE FROM training_progress WHERE user_id=?", (uid,))
            c.execute("DELETE FROM scan_requests WHERE user_id=?", (uid,))


def _callbacks(markup):
    return [btn["callback_data"] for row in markup["inline_keyboard"]
            for btn in row]


def _add_request(user_id, status, created_at=None, username="tester"):
    rid = f"req{user_id}{status}{created_at or time.time()}"
    with bot.db() as c:
        c.execute(
            "INSERT INTO scan_requests (id, user_id, username, ip, auth_ref,"
            " top_ports, status, created_at, expires_at)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (rid, user_id, username, "8.8.8.8", "lab", 10, status,
             created_at or time.time(), time.time() + 3600))


class LibraryContentTests(unittest.TestCase):
    def test_categories_complete(self):
        self.assertGreaterEqual(len(bot.LIBRARY_CATEGORIES), 5)
        for cat in bot.LIBRARY_CATEGORIES:
            self.assertTrue(cat["title"])
            self.assertTrue(cat["commands"])

    def test_all_required_commands_present_once(self):
        names = [c["cmd"] for cat in bot.LIBRARY_CATEGORIES
                 for c in cat["commands"]]
        self.assertEqual(sorted(names), sorted(REQUIRED_COMMANDS))
        self.assertEqual(len(names), len(set(names)))

    def test_every_command_has_what_and_example(self):
        for cat in bot.LIBRARY_CATEGORIES:
            for item in cat["commands"]:
                self.assertTrue(item["what"], item["cmd"])
                self.assertTrue(item["example"], item["cmd"])
                self.assertIn(item["cmd"], item["example"])

    def test_rm_has_safety_warning(self):
        rm = next(c for cat in bot.LIBRARY_CATEGORIES
                  for c in cat["commands"] if c["cmd"] == "rm")
        self.assertIn("⚠️", rm.get("pitfall", ""))

    def test_command_text_renders(self):
        text = bot.library_cmd_text(0, 0)
        self.assertIn("ls", text)
        self.assertIn("ماذا يفعل", text)
        self.assertIn("مثال", text)

    def test_home_text_counts_and_states_read_only(self):
        text = bot.library_home_text()
        total = sum(len(c["commands"]) for c in bot.LIBRARY_CATEGORIES)
        self.assertIn(str(total), text)
        self.assertIn("لا ينفّذ", text)


class GameContentTests(unittest.TestCase):
    def test_games_registered(self):
        for key in ("bandit", "natas", "krypton"):
            self.assertIn(key, bot.TRAINING_GAMES)
            self.assertTrue(bot.TRAINING_GAMES[key]["levels"])

    def test_natas_levels_complete(self):
        self.assertGreaterEqual(len(bot.NATAS_LEVELS), 8)
        for item in bot.NATAS_LEVELS:
            self.assertTrue(item["title"] and item["goal"]
                            and item["concept"] and item["commands"])

    def test_krypton_levels_complete(self):
        self.assertEqual(len(bot.KRYPTON_LEVELS), 6)
        for item in bot.KRYPTON_LEVELS:
            self.assertTrue(item["title"] and item["goal"]
                            and item["concept"] and item["commands"])

    def test_public_entries_present(self):
        natas_home = bot.game_home_text("natas", USER_A)
        self.assertIn("natas0.natas.labs.overthewire.org", natas_home)
        self.assertIn("natas0", natas_home)
        krypton_home = bot.game_home_text("krypton", USER_A)
        self.assertIn("krypton.labs.overthewire.org", krypton_home)
        self.assertIn("2231", krypton_home)
        self.assertIn("S1JZUFRPTklTR1JFQVQ=", krypton_home)

    def test_no_level_passwords_in_new_content(self):
        blob = []
        for levels in (bot.NATAS_LEVELS, bot.KRYPTON_LEVELS):
            for item in levels:
                blob += [item["title"], item["goal"], item["concept"]]
                blob += item["commands"]
        for game in ("natas", "krypton"):
            blob.append(bot.TRAINING_GAMES[game]["intro"])
        joined = "\n".join(blob)
        self.assertIsNone(re.search(r"[A-Za-z0-9]{32}", joined))

    def test_game_level_text_renders(self):
        text = bot.game_level_text("krypton", 0)
        self.assertIn("base64", text.lower())
        self.assertIn("لا ترسلها إلى البوت", text)
        text = bot.game_level_text("natas", 3)
        self.assertIn("robots.txt", text)


class PerGameProgressTests(unittest.TestCase):
    def setUp(self):
        _cleanup(USER_A, USER_B)

    def tearDown(self):
        _cleanup(USER_A, USER_B)

    def test_games_are_independent(self):
        bot.training_mark_done(USER_A, 0, "natas")
        bot.training_mark_done(USER_A, 1, "natas")
        self.assertEqual(bot.training_get_level(USER_A, "natas"), 2)
        self.assertEqual(bot.training_get_level(USER_A, "bandit"), 0)
        self.assertEqual(bot.training_get_level(USER_A, "krypton"), 0)

    def test_caps_per_game(self):
        total = len(bot.KRYPTON_LEVELS)
        self.assertEqual(bot.training_set_level(USER_A, 99, "krypton"),
                         total)
        self.assertEqual(
            bot.training_mark_done(USER_A, total - 1, "krypton"), total)

    def test_reset_one_game_only(self):
        bot.training_mark_done(USER_A, 2, "natas")
        bot.training_mark_done(USER_A, 2, "bandit")
        bot.training_set_level(USER_A, 0, "natas")
        self.assertEqual(bot.training_get_level(USER_A, "natas"), 0)
        self.assertEqual(bot.training_get_level(USER_A, "bandit"), 3)

    def test_migration_from_v123_schema(self):
        tmp = tempfile.mkdtemp()
        path = os.path.join(tmp, "old.db")
        conn = sqlite3.connect(path)
        conn.execute(
            "CREATE TABLE training_progress("
            " user_id INTEGER PRIMARY KEY, level INTEGER DEFAULT 0,"
            " updated_at REAL)")
        conn.execute("INSERT INTO training_progress VALUES (?,?,?)",
                     (USER_A, 4, time.time()))
        conn.commit()
        conn.close()
        with mock.patch.object(bot, "DB_PATH", path):
            self.assertEqual(bot.training_get_level(USER_A), 4)
            self.assertEqual(bot.training_get_level(USER_A, "natas"), 0)
            bot.training_mark_done(USER_A, 0, "natas")
            self.assertEqual(bot.training_get_level(USER_A, "natas"), 1)
            self.assertEqual(bot.training_get_level(USER_A), 4)


class ProgressCardTests(unittest.TestCase):
    def setUp(self):
        _cleanup(USER_A, USER_B)

    def tearDown(self):
        _cleanup(USER_A, USER_B)

    def test_empty_user_card_is_honest(self):
        text = bot.progress_card_text(USER_A)
        self.assertIn("لا توجد طلبات مسجلة", text)
        self.assertIn("Bandit: أكملت 0 من 10", text)
        self.assertIn("Natas", text)
        self.assertIn("Krypton", text)

    def test_counts_come_from_db(self):
        _add_request(USER_A, "completed", created_at=1700000000)
        _add_request(USER_A, "completed", created_at=1700000100)
        _add_request(USER_A, "pending", created_at=1700000200)
        _add_request(USER_B, "failed")
        stats = bot.user_request_stats(USER_A)
        self.assertEqual(stats["total"], 3)
        self.assertEqual(stats["by_status"]["completed"], 2)
        self.assertEqual(stats["by_status"]["pending"], 1)
        text = bot.progress_card_text(USER_A)
        self.assertIn("طلبات الفحص المسجلة: 3", text)
        self.assertIn("مكتملة: 2", text)
        self.assertIn("أول طلب مسجل: " + bot._fmt_date(1700000000), text)
        self.assertIn("tester", text)

    def test_card_shows_training_levels(self):
        bot.training_mark_done(USER_A, 1, "krypton")
        text = bot.progress_card_text(USER_A)
        self.assertIn("Krypton: أكملت 2 من 6", text)

    def test_card_keyboard(self):
        data = _callbacks(bot.progress_card_kb())
        self.assertIn("training", data)
        self.assertIn("my_requests", data)
        self.assertIn("main_menu", data)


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
            mock.patch.object(bot.urllib.request, "urlopen",
                              side_effect=AssertionError("network used")),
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

    def test_main_menu_has_new_buttons(self):
        data = _callbacks(bot.MAIN_KB)
        self.assertIn("library", data)
        self.assertIn("my_progress", data)

    def test_training_kb_links_games_and_card(self):
        data = _callbacks(bot.training_kb())
        self.assertIn("tg_home:natas", data)
        self.assertIn("tg_home:krypton", data)
        self.assertIn("my_progress", data)

    def test_library_flow(self):
        _, text, markup = self._cb("library")
        self.assertIn("مكتبة الأوامر", text)
        self.assertIn("lib_cat:0", _callbacks(markup))
        _, text, markup = self._cb("lib_cat:0")
        self.assertIn("lib_cmd:0:0", _callbacks(markup))
        _, text, markup = self._cb("lib_cmd:0:0")
        self.assertIn("ls", text)
        self.assertIn("lib_cat:0", _callbacks(markup))

    def test_library_out_of_range(self):
        _, text, _ = self._cb("lib_cat:99")
        self.assertIn("غير معروفة", text)
        _, text, _ = self._cb("lib_cmd:0:99")
        self.assertIn("غير معروف", text)

    def test_game_flow_natas(self):
        _, text, markup = self._cb("tg_home:natas")
        self.assertIn("Natas", text)
        self.assertIn("tg_levels:natas", _callbacks(markup))
        _, text, markup = self._cb("tg_levels:natas")
        self.assertIn("tg_level:natas:0", _callbacks(markup))
        _, text, markup = self._cb("tg_level:natas:0")
        self.assertIn("مصدر الصفحة", text)
        self.assertIn("tg_done:natas:0", _callbacks(markup))
        _, text, _ = self._cb("tg_done:natas:0")
        self.assertIn("✅", text)
        self.assertEqual(bot.training_get_level(USER_A, "natas"), 1)
        self.assertEqual(bot.training_get_level(USER_A, "bandit"), 0)
        _, text, markup = self._cb("tg_progress:natas")
        self.assertIn("أكملت 1 من", text)
        self._cb("tg_reset:natas")
        self.assertEqual(bot.training_get_level(USER_A, "natas"), 0)

    def test_game_flow_krypton_complete(self):
        total = len(bot.KRYPTON_LEVELS)
        bot.training_set_level(USER_A, total - 1, "krypton")
        _, text, _ = self._cb(f"tg_done:krypton:{total - 1}")
        self.assertIn("🏆", text)

    def test_game_unknown(self):
        _, text, _ = self._cb("tg_home:leviathan")
        self.assertIn("غير معروفة", text)
        _, text, _ = self._cb("tg_level:natas:99")
        self.assertIn("غير معروف", text)

    def test_my_progress_handler(self):
        _add_request(USER_A, "completed")
        _, text, markup = self._cb("my_progress")
        self.assertIn("بطاقة تقدّمي", text)
        self.assertIn("طلبات الفحص المسجلة: 1", text)
        self.assertIn("training", _callbacks(markup))

    def test_library_and_progress_commands(self):
        with mock.patch.object(bot, "send") as send_mock:
            bot.handle_message({
                "chat": {"id": 555}, "from": {"id": USER_A},
                "text": "/library"})
            self.assertIn("مكتبة الأوامر", send_mock.call_args[0][1])
            bot.handle_message({
                "chat": {"id": 555}, "from": {"id": USER_A},
                "text": "/progress"})
            self.assertIn("بطاقة تقدّمي", send_mock.call_args[0][1])


if __name__ == "__main__":
    unittest.main()
