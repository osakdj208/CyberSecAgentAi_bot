import os, re, sys, tempfile, unittest
from unittest import mock

os.environ["SCAN_APPROVAL_SECRET"] = "test-approval-secret-at-least-32-bytes"
os.environ.setdefault("BOT_DB_PATH", os.path.join(tempfile.mkdtemp(), "test.db"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import bot

USER_A = 777127
USER_B = 777128

# Operational attack-execution syntax that must never appear in the
# curriculum: command lines / invocation forms of attack tools.
FORBIDDEN = [
    "hydra ", "hashcat", "john --", "msfconsole", "use exploit",
    "mimikatz", "sekurlsa", "sqlmap", "setoolkit", "evilginx",
    "responder -I", "crackmapexec",
]
# Bare tool names whose presence at all would mean attack tooling is
# being taught operationally (case-insensitive scan).
FORBIDDEN_BARE = [
    "hydra", "hashcat", "mimikatz", "sekurlsa", "sqlmap",
    "setoolkit", "evilginx", "crackmapexec", "msfconsole",
]
# Payload-shaped strings that must never appear either.
FORBIDDEN_PAYLOADS = [
    "' or '1'='1", "' or 1=1", "<script>", "bash -i", "nc -l",
    "/bin/sh", "powershell -e", "../../etc/passwd",
]

LAYER_KEYS = ("scenario", "defender", "defense", "lab")


def _cleanup(*user_ids):
    with bot.db() as c:
        for uid in user_ids:
            c.execute("DELETE FROM training_progress WHERE user_id=?", (uid,))


def _callbacks(markup):
    if not markup:
        return []
    return [btn["callback_data"] for row in markup["inline_keyboard"]
            for btn in row]


def _all_lesson_text():
    parts = [bot.ACADEMY_INTRO] if hasattr(bot, "ACADEMY_INTRO") else []
    parts.append(bot.academy_home_text(USER_A))
    for les in bot.ACADEMY_LESSONS:
        parts.append(les["title"])
        for key in LAYER_KEYS:
            parts.append(les[key])
    for idx in range(len(bot.ACADEMY_LESSONS)):
        for page in range(len(bot.ACADEMY_LAYERS)):
            parts.append(bot.academy_lesson_text(idx, page))
    return "\n".join(parts)


class ContentGuardTests(unittest.TestCase):
    def test_eight_lessons_in_order(self):
        self.assertEqual(len(bot.ACADEMY_LESSONS), 8)
        titles = [les["title"] for les in bot.ACADEMY_LESSONS]
        self.assertIn("التصيّد", titles[0])
        self.assertIn("كلمات المرور", titles[1])
        self.assertIn("سرقة بيانات الاعتماد", titles[2])
        self.assertIn("التنصّت", titles[3])
        self.assertIn("الحقن", titles[4])
        self.assertIn("تجاوز ضوابط الوصول", titles[5])
        self.assertIn("تصعيد الصلاحيات", titles[6])
        self.assertIn("الأنفاق", titles[7])

    def test_no_forbidden_attack_syntax_anywhere(self):
        blob = _all_lesson_text()
        low = blob.lower()
        for needle in FORBIDDEN:
            self.assertNotIn(needle.lower(), low,
                             f"forbidden attack syntax present: {needle!r}")

    def test_no_bare_attack_tool_names(self):
        blob = _all_lesson_text()
        low = blob.lower()
        for needle in FORBIDDEN_BARE:
            self.assertNotIn(needle, low,
                             f"attack tool named: {needle!r}")

    def test_no_payloads(self):
        blob = _all_lesson_text()
        low = blob.lower()
        for needle in FORBIDDEN_PAYLOADS:
            self.assertNotIn(needle, low,
                             f"payload-shaped string present: {needle!r}")

    def test_no_ready_to_run_attack_commands(self):
        # No line of any lesson may be a shell command invoking a
        # known attack-family tool, and no lesson may contain a
        # shell prompt line at all.
        blob = _all_lesson_text()
        for line in blob.splitlines():
            s = line.strip()
            self.assertFalse(s.startswith("$ "),
                             f"shell-prompt line present: {s[:60]!r}")
            self.assertIsNone(
                re.match(r"(?i)^(sudo\s+)?(nmap|masscan|nikto|gobuster|"
                         r"dirsearch|ffuf|feroxbuster|wapiti|skipfish)\s+-", s),
                f"scanner command line present: {s[:60]!r}")


class LessonStructureTests(unittest.TestCase):
    def test_every_lesson_has_all_four_layers(self):
        self.assertEqual(len(bot.ACADEMY_LAYERS), 4)
        for les in bot.ACADEMY_LESSONS:
            for key in LAYER_KEYS:
                self.assertIn(key, les)
                self.assertGreater(len(les[key]), 150,
                                   f"layer {key} too thin in {les['title']}")

    def test_layers_are_the_four_required(self):
        titles = [t for t, _ in bot.ACADEMY_LAYERS]
        joined = " ".join(titles)
        self.assertIn("سيناريو التنفيذ", joined)
        self.assertIn("ما يراه المدافع", joined)
        self.assertIn("الحماية العملية", joined)
        self.assertIn("تتمرّن", joined)

    def test_defense_layer_is_defensive(self):
        # Each defense layer must actually teach defense: hardening /
        # monitoring vocabulary, not just narration.
        markers = ("فعّل", "عطّل", "راجع", "راقب", "حماية", "سياسة",
                   "تحقّق", "حدّث", "أزل", "احظر", "قيّد", "قلّل")
        for les in bot.ACADEMY_LESSONS:
            hits = [m for m in markers if m in les["defense"]]
            self.assertGreaterEqual(len(hits), 2,
                                    f"defense layer thin in {les['title']}")

    def test_lab_layer_points_to_legit_labs(self):
        markers = ("PortSwigger", "TryHackMe", "OverTheWire", "Natas",
                   "Bandit", "مختبرك", "مختبرات", "افتراضية", "جهازك")
        for les in bot.ACADEMY_LESSONS:
            self.assertTrue(any(m in les["lab"] for m in markers),
                            f"lab layer lacks a lab pointer: {les['title']}")

    def test_lesson_text_renders_all_pages(self):
        for idx in range(len(bot.ACADEMY_LESSONS)):
            for page in range(len(bot.ACADEMY_LAYERS)):
                text = bot.academy_lesson_text(idx, page)
                self.assertIn(f"الدرس {idx + 1}", text)
                self.assertIn(bot.ACADEMY_LAYERS[page][0], text)
                self.assertLess(len(text), 4096)

    def test_home_states_order_and_limits(self):
        text = bot.academy_home_text(USER_A)
        self.assertIn("منهج الفهم والحماية", text)
        self.assertIn("بالترتيب", text)
        self.assertIn("لا تعليمات تنفيذ هجومية", text)


class ProgressTests(unittest.TestCase):
    def setUp(self):
        _cleanup(USER_A, USER_B)

    def tearDown(self):
        _cleanup(USER_A, USER_B)

    def test_default_zero(self):
        self.assertEqual(bot.training_get_level(USER_A, "academy"), 0)

    def test_ordered_advance(self):
        self.assertEqual(bot.academy_mark_done(USER_A, 0), 1)
        self.assertEqual(bot.academy_mark_done(USER_A, 1), 2)
        self.assertEqual(bot.training_get_level(USER_A, "academy"), 2)

    def test_out_of_order_does_not_advance(self):
        self.assertEqual(bot.academy_mark_done(USER_A, 3), 0)
        self.assertEqual(bot.academy_mark_done(USER_A, 7), 0)
        bot.academy_mark_done(USER_A, 0)
        self.assertEqual(bot.academy_mark_done(USER_A, 2), 1)
        self.assertEqual(bot.training_get_level(USER_A, "academy"), 1)

    def test_repeat_done_does_not_regress_or_skip(self):
        bot.academy_mark_done(USER_A, 0)
        self.assertEqual(bot.academy_mark_done(USER_A, 0), 1)

    def test_cap_at_eight(self):
        for i in range(8):
            bot.academy_mark_done(USER_A, i)
        self.assertEqual(bot.training_get_level(USER_A, "academy"), 8)
        self.assertEqual(bot.academy_mark_done(USER_A, 7), 8)
        self.assertEqual(bot.training_set_level(USER_A, 99, "academy"), 8)

    def test_reset(self):
        bot.academy_mark_done(USER_A, 0)
        bot.training_set_level(USER_A, 0, "academy")
        self.assertEqual(bot.training_get_level(USER_A, "academy"), 0)

    def test_games_unaffected(self):
        bot.academy_mark_done(USER_A, 0)
        self.assertEqual(bot.training_get_level(USER_A, "bandit"), 0)
        bot.training_mark_done(USER_A, 0)
        self.assertEqual(bot.training_get_level(USER_A, "academy"), 1)

    def test_progress_card_has_academy_row(self):
        bot.academy_mark_done(USER_A, 0)
        bot.academy_mark_done(USER_A, 1)
        card = bot.progress_card_text(USER_A)
        self.assertIn("منهج الفهم والحماية: أكملت 2 من 8 دروس", card)
        self.assertIn("Bandit", card)


class KeyboardTests(unittest.TestCase):
    def setUp(self):
        _cleanup(USER_A)

    def tearDown(self):
        _cleanup(USER_A)

    def test_training_kb_has_academy_button(self):
        self.assertIn("academy", _callbacks(bot.training_kb()))

    def test_academy_kb_lists_all_lessons(self):
        data = _callbacks(bot.academy_kb(USER_A))
        for i in range(8):
            self.assertIn(f"ac_lesson:{i}:0", data)
        self.assertIn("ac_progress", data)
        self.assertIn("training", data)

    def test_first_page_kb_has_next_no_prev_no_done(self):
        data = _callbacks(bot.academy_lesson_kb(USER_A, 0, 0))
        self.assertIn("ac_lesson:0:1", data)
        self.assertNotIn("ac_done:0", data)

    def test_middle_page_kb_has_both_navs(self):
        data = _callbacks(bot.academy_lesson_kb(USER_A, 0, 1))
        self.assertIn("ac_lesson:0:0", data)
        self.assertIn("ac_lesson:0:2", data)

    def test_last_page_shows_done_only_for_current_lesson(self):
        data = _callbacks(bot.academy_lesson_kb(USER_A, 0, 3))
        self.assertIn("ac_done:0", data)
        # A future lesson's last page must NOT offer completion.
        data2 = _callbacks(bot.academy_lesson_kb(USER_A, 2, 3))
        self.assertNotIn("ac_done:2", data2)

    def test_progress_kb_points_to_current_lesson(self):
        bot.academy_mark_done(USER_A, 0)
        data = _callbacks(bot.academy_progress_kb(USER_A))
        self.assertIn("ac_lesson:1:0", data)
        self.assertIn("ac_reset", data)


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
            mock.patch("urllib.request.urlopen",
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
            "from": {"id": user_id, "username": "student"},
        })
        return self.sent[-1]

    def test_academy_home(self):
        _, text, markup = self._cb("academy")
        self.assertIn("منهج الفهم والحماية", text)
        self.assertIn("ac_lesson:0:0", _callbacks(markup))

    def test_paging_flow(self):
        _, text, markup = self._cb("ac_lesson:0:0")
        self.assertIn("سيناريو التنفيذ", text)
        self.assertIn("ac_lesson:0:1", _callbacks(markup))
        _, text, markup = self._cb("ac_lesson:0:1")
        self.assertIn("ما يراه المدافع", text)
        _, text, markup = self._cb("ac_lesson:0:3")
        self.assertIn("تتمرّن", text)
        self.assertIn("ac_done:0", _callbacks(markup))

    def test_lesson_out_of_range(self):
        _, text, _ = self._cb("ac_lesson:9:0")
        self.assertIn("غير معروف", text)
        _, text, _ = self._cb("ac_lesson:0:7")
        self.assertIn("غير معروف", text)

    def test_done_in_order_advances(self):
        _, text, _ = self._cb("ac_done:0")
        self.assertIn("✅", text)
        self.assertEqual(bot.training_get_level(USER_A, "academy"), 1)

    def test_done_out_of_order_locked(self):
        _, text, _ = self._cb("ac_done:3")
        self.assertIn("🔒", text)
        self.assertEqual(bot.training_get_level(USER_A, "academy"), 0)

    def test_done_repeat_is_acknowledged(self):
        self._cb("ac_done:0")
        _, text, _ = self._cb("ac_done:0")
        self.assertIn("منجز عندك أصلاً", text)
        self.assertEqual(bot.training_get_level(USER_A, "academy"), 1)

    def test_full_completion(self):
        for i in range(8):
            _, text, _ = self._cb(f"ac_done:{i}")
        self.assertIn("🏆", text)
        self.assertEqual(bot.training_get_level(USER_A, "academy"), 8)
        _, text, markup = self._cb("ac_progress")
        self.assertIn("أكملت الدروس الثمانية", text)
        self.assertNotIn("ac_lesson:8:0", _callbacks(markup))

    def test_progress_and_reset(self):
        self._cb("ac_done:0")
        _, text, markup = self._cb("ac_progress")
        self.assertIn("أكملت 1 من 8", text)
        self.assertIn("ac_lesson:1:0", _callbacks(markup))
        self._cb("ac_reset")
        self.assertEqual(bot.training_get_level(USER_A, "academy"), 0)

    def test_academy_command_message(self):
        with mock.patch.object(bot, "send") as send_mock:
            bot.handle_message({
                "chat": {"id": 555}, "from": {"id": USER_A},
                "text": "/academy"})
        self.assertTrue(send_mock.called)
        self.assertIn("منهج الفهم والحماية", send_mock.call_args[0][1])

    def test_progress_card_via_callback_has_academy(self):
        _, text, _ = self._cb("my_progress")
        self.assertIn("منهج الفهم والحماية", text)


class VersionTests(unittest.TestCase):
    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.103")

    def test_catalog_mentions_curriculum(self):
        self.assertIn("منهج الفهم والحماية", bot.CATALOG_NOTE)
        self.assertIn("(20)", bot.CATALOG_NOTE)


if __name__ == "__main__":
    unittest.main()
