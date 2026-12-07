"""Tests for bot v12.63 — «مسارات التخصص»
(Specialization Tracks in the Training Corner):
four tracks (API / mobile / SSO / business logic),
six ordered lessons each in the academy's
four-layer style, a 10-question quiz per track
(pass >= 7), the «مكتمل 🏅» double gate (lessons
AND quiz), and the track-independent «منهجية
الحسابين» methodology lesson (text only).

Covered: content structure and counts (4 tracks
x 6 lessons x 4 layers, 10 quiz questions/track,
answer-key sanity), the academy content guard
re-applied to every track text (no attack-tool
syntax, no payloads, no shell-prompt lines),
ordering enforcement (locked lessons carry no
button, the lesson handler refuses them, and
mark-done advances only the current lesson),
progress persistence through the training
adapter (per-track games, clamping, quiz best),
quiz sessions (full pass, partial pass, missed
lesson pointers, stale taps, quit), the
completion gate, progress-card rendering, the
methodology lesson (presence, hard lines,
mark-done flow), non-interference with
academy/bandit/quiz progress, and the handler
flows (/tracks command + callbacks).
"""
import os
import re
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(
    os.path.dirname(__file__), ".."))
os.environ.setdefault("ENGINE_API_TOKEN", "test")
os.environ.setdefault("SCAN_APPROVAL_SECRET",
                      "s" * 40)
_fd, _DB = tempfile.mkstemp(suffix=".sqlite3")
os.close(_fd)
os.environ["BOT_DB_PATH"] = _DB

import bot  # noqa: E402

USER = 663001
OTHER = 663002
CHAT = 777703

LAYER_KEYS = ("scenario", "defender", "defense", "lab")
TRACK_GAMES = ("track_api", "track_mobile", "track_sso",
               "track_logic", "tquiz_api", "tquiz_mobile",
               "tquiz_sso", "tquiz_logic", "track_method")

# The academy's content guard (test_bot_v127.py), re-applied
# verbatim to every track/methodology text.
FORBIDDEN = [
    "hydra ", "hashcat", "john --", "msfconsole", "use exploit",
    "mimikatz", "sekurlsa", "sqlmap", "setoolkit", "evilginx",
    "responder -I", "crackmapexec",
]
FORBIDDEN_BARE = [
    "hydra", "hashcat", "mimikatz", "sekurlsa", "sqlmap",
    "setoolkit", "evilginx", "crackmapexec", "msfconsole",
]
FORBIDDEN_PAYLOADS = [
    "' or '1'='1", "' or 1=1", "<script>", "bash -i", "nc -l",
    "/bin/sh", "powershell -e", "../../etc/passwd",
]


def _cleanup(*user_ids):
    with bot.db() as c:
        for uid in user_ids:
            c.execute(
                "DELETE FROM training_progress WHERE user_id=?",
                (uid,))


def _callbacks(markup):
    if not markup:
        return []
    return [btn["callback_data"]
            for row in markup["inline_keyboard"]
            for btn in row]


def _all_track_text():
    parts = [bot.tracks_home_text(USER),
             bot.method_home_text(USER),
             bot.method_lesson_text(0)]
    for key in bot.TRACK_ORDER:
        tr = bot.TRACKS[key]
        parts.append(tr["name"])
        parts.append(tr["tagline"])
        parts.append(bot.track_home_text(USER, key))
        for les in tr["lessons"]:
            parts.append(les["title"])
            for lk in LAYER_KEYS:
                parts.append(les[lk])
        for idx in range(len(tr["lessons"])):
            for page in range(len(bot.TRACK_LAYERS)):
                parts.append(bot.track_lesson_text(key, idx, page))
        for q in tr["quiz"]:
            parts.append(q["q"])
            parts.extend(q["options"])
            parts.append(q["why"])
    for lk in LAYER_KEYS:
        parts.append(bot.METHOD_LESSON[lk])
    for page in range(len(bot.METHOD_LAYERS)):
        parts.append(bot.method_lesson_text(page))
    return "\n".join(parts)


class StructureTests(unittest.TestCase):

    def test_four_tracks_in_order(self):
        self.assertEqual(bot.TRACK_ORDER,
                         ["api", "mobile", "sso", "logic"])
        self.assertEqual(set(bot.TRACKS), set(bot.TRACK_ORDER))
        names = [bot.TRACKS[k]["name"] for k in bot.TRACK_ORDER]
        self.assertIn("API", names[0])
        self.assertIn("الجوال", names[1])
        self.assertIn("الدخول الموحّد", names[2])
        self.assertIn("منطق الأعمال", names[3])

    def test_six_lessons_per_track_with_full_layers(self):
        for key in bot.TRACK_ORDER:
            lessons = bot.TRACKS[key]["lessons"]
            self.assertEqual(len(lessons), 6, key)
            for les in lessons:
                for lk in LAYER_KEYS:
                    text = les[lk]
                    # substantive, not a stub: every layer
                    # carries real teaching text.
                    self.assertGreater(len(text), 200,
                                       (key, les["title"], lk))

    def test_lesson_titles_match_the_spec(self):
        api = [l["title"] for l in bot.TRACKS["api"]["lessons"]]
        self.assertIn("BOLA", api[1])
        self.assertIn("GraphQL", api[4])
        mob = [l["title"] for l in bot.TRACKS["mobile"]["lessons"]]
        self.assertTrue(any("تثبيت الشهادة" in t for t in mob))
        self.assertTrue(any("التحليل الساكن" in t for t in mob))
        sso = [l["title"] for l in bot.TRACKS["sso"]["lessons"]]
        self.assertTrue(any("OAuth2" in t for t in sso))
        self.assertTrue(any("SAML" in t for t in sso))
        self.assertTrue(any("MFA" in t for t in sso))
        log = [l["title"] for l in bot.TRACKS["logic"]["lessons"]]
        self.assertTrue(any("السباق" in t for t in log))
        self.assertTrue(any("القسائم" in t for t in log))

    def test_quiz_banks(self):
        self.assertEqual(bot.TRACK_QUIZ_LEN, 10)
        self.assertEqual(bot.TRACK_QUIZ_PASS, 7)
        for key in bot.TRACK_ORDER:
            bank = bot.TRACKS[key]["quiz"]
            self.assertEqual(len(bank), 10, key)
            for q in bank:
                self.assertEqual(len(q["options"]), 4, q["q"])
                self.assertEqual(len(set(q["options"])), 4,
                                 q["q"])
                self.assertIn(q["answer"], range(4))
                self.assertIn(q["lesson"], range(1, 7))
                self.assertGreater(len(q["why"]), 10)

    def test_track_layers_are_academy_layers(self):
        self.assertEqual(bot.TRACK_LAYERS, bot.ACADEMY_LAYERS)
        self.assertEqual(len(bot.METHOD_LAYERS), 4)


class ContentGuardTests(unittest.TestCase):

    def test_no_forbidden_attack_syntax_anywhere(self):
        low = _all_track_text().lower()
        for needle in FORBIDDEN:
            self.assertNotIn(needle.lower(), low,
                             f"forbidden attack syntax: {needle!r}")

    def test_no_bare_attack_tool_names(self):
        low = _all_track_text().lower()
        for needle in FORBIDDEN_BARE:
            self.assertNotIn(needle, low,
                             f"attack tool named: {needle!r}")

    def test_no_payloads(self):
        low = _all_track_text().lower()
        for needle in FORBIDDEN_PAYLOADS:
            self.assertNotIn(needle, low,
                             f"payload-shaped string: {needle!r}")

    def test_no_ready_to_run_scanner_lines(self):
        for line in _all_track_text().splitlines():
            s = line.strip()
            self.assertFalse(s.startswith("$ "),
                             f"shell-prompt line: {s[:60]!r}")
            self.assertIsNone(
                re.match(r"(?i)^(sudo\s+)?(nmap|masscan|nikto|"
                         r"gobuster|dirsearch|ffuf|feroxbuster|"
                         r"wapiti|skipfish)\s+-", s),
                f"scanner command line: {s[:60]!r}")

    def test_race_lesson_states_the_lab_only_line(self):
        blob = "\n".join(
            bot.TRACKS["logic"]["lessons"][1][k]
            for k in LAYER_KEYS)
        self.assertIn("القياس هو الاستغلال", blob)
        self.assertIn("المختبرات", blob)


class ProgressTests(unittest.TestCase):

    def setUp(self):
        _cleanup(USER, OTHER)

    def tearDown(self):
        _cleanup(USER, OTHER)

    def test_totals_and_clamping(self):
        self.assertEqual(bot._training_total("track_api"), 6)
        self.assertEqual(bot._training_total("tquiz_api"), 10)
        self.assertEqual(bot._training_total("track_method"), 1)
        self.assertEqual(
            bot.training_set_level(USER, 99, "track_api"), 6)
        self.assertEqual(
            bot.training_set_level(USER, 99, "tquiz_sso"), 10)
        self.assertEqual(
            bot.training_set_level(USER, 99, "track_method"), 1)
        self.assertEqual(
            bot.training_get_level(USER, "track_api"), 6)

    def test_mark_done_advances_only_current(self):
        self.assertEqual(bot.track_mark_done(USER, "api", 2), 0)
        self.assertEqual(
            bot.training_get_level(USER, "track_api"), 0)
        self.assertEqual(bot.track_mark_done(USER, "api", 0), 1)
        self.assertEqual(bot.track_mark_done(USER, "api", 0), 1)
        self.assertEqual(bot.track_mark_done(USER, "api", 1), 2)
        # another track is untouched
        self.assertEqual(
            bot.training_get_level(USER, "track_mobile"), 0)

    def test_locked_lessons_have_no_button(self):
        data = _callbacks(bot.track_kb(USER, "api"))
        self.assertIn("trk_lesson:api:0:0", data)
        for j in range(1, 6):
            self.assertNotIn(f"trk_lesson:api:{j}:0", data)
        bot.track_mark_done(USER, "api", 0)
        data = _callbacks(bot.track_kb(USER, "api"))
        self.assertIn("trk_lesson:api:1:0", data)
        self.assertNotIn("trk_lesson:api:2:0", data)

    def test_done_button_only_for_current_on_last_page(self):
        data = _callbacks(bot.track_lesson_kb(USER, "api", 0, 3))
        self.assertIn("trk_done:api:0", data)
        data = _callbacks(bot.track_lesson_kb(USER, "api", 0, 0))
        self.assertNotIn("trk_done:api:0", data)
        data = _callbacks(bot.track_lesson_kb(USER, "api", 1, 3))
        self.assertNotIn("trk_done:api:1", data)

    def test_per_user_isolation(self):
        bot.track_mark_done(USER, "logic", 0)
        self.assertEqual(
            bot.training_get_level(OTHER, "track_logic"), 0)


class QuizTests(unittest.TestCase):

    def setUp(self):
        _cleanup(USER, OTHER)
        bot.STATE.pop(CHAT, None)

    def tearDown(self):
        _cleanup(USER, OTHER)
        bot.STATE.pop(CHAT, None)

    def _run(self, key, correct_positions):
        """Run a full session answering correctly exactly at
        the given question positions (0..9)."""
        order = list(range(10))
        text, kb = bot.track_quiz_start(CHAT, USER, key,
                                        order=order)
        final = None
        for pos in range(10):
            item = bot.TRACKS[key]["quiz"][order[pos]]
            opt = item["answer"] if pos in correct_positions \
                else (item["answer"] + 1) % 4
            text, kb = bot.track_quiz_answer(CHAT, USER, pos, opt)
            final = text
        return final

    def test_full_pass_scores_ten_and_stores_best(self):
        final = self._run("api", set(range(10)))
        self.assertIn("درجتك: 10 من 10", final)
        self.assertEqual(
            bot.training_get_level(USER, "tquiz_api"), 10)
        self.assertNotIn(CHAT, bot.STATE)

    def test_partial_pass_stores_best_and_points_at_lessons(self):
        # miss questions at positions 0 and 1 (lessons 1 and 2
        # of the api bank)
        final = self._run("api", set(range(2, 10)))
        self.assertIn("درجتك: 8 من 10", final)
        self.assertEqual(
            bot.training_get_level(USER, "tquiz_api"), 8)
        self.assertIn("الدرس 1", final)
        self.assertIn("الدرس 2", final)

    def test_best_never_regresses(self):
        self._run("mobile", set(range(10)))
        self._run("mobile", set())
        self.assertEqual(
            bot.training_get_level(USER, "tquiz_mobile"), 10)

    def test_stale_tap_reserves_current_question(self):
        bot.track_quiz_start(CHAT, USER, "sso",
                             order=list(range(10)))
        text, _ = bot.track_quiz_answer(CHAT, USER, 5, 0)
        self.assertIn("سؤال سابق", text)
        self.assertEqual(bot.STATE[CHAT]["tquiz"]["pos"], 0)

    def test_answer_without_session(self):
        text, _ = bot.track_quiz_answer(CHAT, USER, 0, 0)
        self.assertIn("لا جلسة اختبار مسار", text)

    def test_completion_gate_needs_lessons_and_quiz(self):
        self._run("logic", set(range(10)))
        self.assertFalse(bot.track_is_complete(USER, "logic"))
        for i in range(6):
            bot.track_mark_done(USER, "logic", i)
        self.assertTrue(bot.track_is_complete(USER, "logic"))
        card = bot.track_home_text(USER, "logic")
        self.assertIn("مكتمل", card)

    def test_quiz_below_pass_does_not_complete(self):
        for i in range(6):
            bot.track_mark_done(USER, "api", i)
        self._run("api", set(range(6)))  # 6/10 < 7
        self.assertFalse(bot.track_is_complete(USER, "api"))


class MethodologyTests(unittest.TestCase):

    def setUp(self):
        _cleanup(USER, OTHER)

    def tearDown(self):
        _cleanup(USER, OTHER)

    def test_lesson_present_with_hard_lines(self):
        blob = "\n".join(bot.METHOD_LESSON[k]
                         for k in LAYER_KEYS)
        self.assertIn("الخطوط الحمراء", blob)
        self.assertIn("لا حسابات للغير أبداً", blob)
        self.assertIn("بياناتك أنت", blob)
        self.assertIn("سياسة البرنامج", blob)
        home = bot.method_home_text(USER)
        self.assertIn("لا أدوات", home)
        self.assertIn("لا أتمتة", home)

    def test_mark_done_and_state(self):
        self.assertEqual(
            bot.training_get_level(USER, "track_method"), 0)
        self.assertEqual(bot.method_mark_done(USER), 1)
        self.assertEqual(
            bot.training_get_level(USER, "track_method"), 1)
        self.assertIn("✅", bot.method_home_text(USER))

    def test_done_button_only_on_last_section(self):
        data = _callbacks(bot.method_lesson_kb(USER, 3))
        self.assertIn("method_done", data)
        data = _callbacks(bot.method_lesson_kb(USER, 0))
        self.assertNotIn("method_done", data)
        bot.method_mark_done(USER)
        data = _callbacks(bot.method_lesson_kb(USER, 3))
        self.assertNotIn("method_done", data)

    def test_lesson_pages_render(self):
        for page in range(4):
            text = bot.method_lesson_text(page)
            self.assertIn("منهجية الحسابين", text)
            self.assertIn(f"قسم {page + 1} من 4", text)


class CardAndMenuTests(unittest.TestCase):

    def setUp(self):
        _cleanup(USER, OTHER)

    def tearDown(self):
        _cleanup(USER, OTHER)

    def test_training_kb_has_tracks_button(self):
        self.assertIn("tracks", _callbacks(bot.training_kb()))

    def test_tracks_kb_lists_tracks_and_method(self):
        data = _callbacks(bot.tracks_kb(USER))
        for key in bot.TRACK_ORDER:
            self.assertIn(f"trk_open:{key}", data)
        self.assertIn("method", data)
        self.assertIn("my_progress", data)

    def test_progress_card_tracks_section(self):
        bot.track_mark_done(USER, "api", 0)
        bot.track_mark_done(USER, "api", 1)
        bot.training_set_level(USER, 8, "tquiz_api")
        card = bot.progress_card_text(USER)
        self.assertIn("🎯 مسارات التخصص:", card)
        self.assertIn("دروس 2 من 6", card)
        self.assertIn("اختبار 8 من 10", card)
        self.assertIn("منهجية الحسابين: لم تُقرأ بعد", card)
        # the pre-existing rows are intact
        self.assertIn("منهج الفهم والحماية", card)
        self.assertIn("Bandit", card)

    def test_progress_card_completion_mark(self):
        for i in range(6):
            bot.track_mark_done(USER, "sso", i)
        bot.training_set_level(USER, 9, "tquiz_sso")
        card = bot.progress_card_text(USER)
        self.assertIn("🏅 مكتمل", card)

    def test_non_interference_with_existing_progress(self):
        bot.academy_mark_done(USER, 0)
        bot.training_set_level(USER, 5, "quiz")
        bot.track_mark_done(USER, "api", 0)
        bot.method_mark_done(USER)
        self.assertEqual(
            bot.training_get_level(USER, "academy"), 1)
        self.assertEqual(bot.training_get_level(USER, "quiz"), 5)
        self.assertEqual(
            bot.training_get_level(USER, "bandit"), 0)
        self.assertEqual(
            bot.training_get_level(USER, "track_api"), 1)


class HandlerTests(unittest.TestCase):

    def setUp(self):
        _cleanup(USER, OTHER)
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
        _cleanup(USER, OTHER)
        bot.STATE.pop(CHAT, None)

    def msg(self, text, uid=USER):
        return {"chat": {"id": CHAT},
                "from": {"id": uid}, "text": text}

    def cb(self, data, uid=USER):
        with mock.patch.object(bot, "tg",
                               lambda *a, **k: {}):
            bot.handle_callback({
                "id": "cbx", "data": data,
                "from": {"id": uid},
                "message": {"chat": {"id": CHAT}}})

    def texts(self):
        return [t for _c, t, _m in self.sent]

    def test_tracks_command(self):
        bot.handle_message(self.msg("/tracks"))
        self.assertTrue(any("مسارات التخصص" in t
                            for t in self.texts()))

    def test_callback_flow_open_and_locked_lesson(self):
        self.cb("tracks")
        self.assertTrue(any("مسارات التخصص" in t
                            for t in self.texts()))
        self.sent.clear()
        self.cb("trk_open:api")
        self.assertTrue(any("مسار API" in t
                            for t in self.texts()))
        self.sent.clear()
        self.cb("trk_lesson:api:3:0")
        self.assertTrue(any("مقفل" in t for t in self.texts()))
        self.assertEqual(
            bot.training_get_level(USER, "track_api"), 0)

    def test_callback_done_flow(self):
        self.cb("trk_lesson:api:0:3")
        self.assertTrue(any("تشريح REST" in t
                            for t in self.texts()))
        self.cb("trk_done:api:0")
        self.assertEqual(
            bot.training_get_level(USER, "track_api"), 1)
        self.sent.clear()
        self.cb("trk_done:api:0")
        self.assertTrue(any("منجز عندك أصلاً" in t
                            for t in self.texts()))
        self.cb("trk_done:api:5")
        self.assertTrue(any("بالترتيب" in t
                            for t in self.texts()))

    def test_callback_quiz_flow(self):
        self.cb("tq_start:mobile")
        self.assertEqual(bot.STATE[CHAT]["step"],
                         "tquiz_active")
        sess = bot.STATE[CHAT]["tquiz"]
        item = bot.TRACKS["mobile"]["quiz"][sess["order"][0]]
        self.cb(f"tq_ans:0:{item['answer']}")
        self.assertEqual(bot.STATE[CHAT]["tquiz"]["score"], 1)

    def test_callback_method_flow(self):
        self.cb("method")
        self.assertTrue(any("منهجية الحسابين" in t
                            for t in self.texts()))
        self.cb("method_lesson:3")
        self.cb("method_done")
        self.assertEqual(
            bot.training_get_level(USER, "track_method"), 1)

    def test_callback_reset_keeps_quiz_best(self):
        bot.track_mark_done(USER, "api", 0)
        bot.training_set_level(USER, 9, "tquiz_api")
        self.cb("trk_reset:api")
        self.assertEqual(
            bot.training_get_level(USER, "track_api"), 0)
        self.assertEqual(
            bot.training_get_level(USER, "tquiz_api"), 9)

    def test_unknown_track_callback(self):
        self.cb("trk_open:nope")
        self.assertTrue(any("غير معروف" in t
                            for t in self.texts()))

    def test_catalog_and_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.102")
        self.assertIn("(57) مسارات التخصص", bot.CATALOG_NOTE)
        self.assertIn("منهجية الحسابين", bot.CATALOG_NOTE)


if __name__ == "__main__":
    unittest.main()
