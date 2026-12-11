"""Tests for bot v12.67 — «لوحة الشرف المقلوبة»
(/logresult, /myrecord, /honorboard).

All expectations are computed BY HAND from the
published formulas: decided = every logged
outcome; acceptance rate = accepted / decided
x 100 (one decimal); clean streak = the run
of consecutive most-recent accepted outcomes
until the first non-accepted (a duplicate
breaks it too); board floor = 3 decided;
board order = rate DESC, current streak DESC,
accepted DESC, earliest first-log ASC.

Fixture students (timestamps step 3600s):
  A 667001: acc, acc, acc, info, acc
     -> decided 5, accepted 4, rate 80.0,
        current streak 1, best streak 3
        (best != current: divergence case)
  B 667002: acc, acc, rej, acc, acc
     -> decided 5, accepted 4, rate 80.0,
        current 2, best 2, first_ts earlier
  E 667005: acc, acc, info, acc, acc
     -> decided 5, accepted 4, rate 80.0,
        current 2, best 2, first_ts later
        (ties B on rate+streak+accepted, so
        first_ts ASC puts B above E)
  C 667003: acc x4 -> decided 4, rate 100.0,
        current 4 -> board rank 1
  D 667004: acc, rej -> decided 2 -> below
        the floor, absent from the board
Board order: C, B, E, A (4 eligible).
"""
import datetime
import os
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

A, B, C, D, E = 667001, 667002, 667003, 667004, 667005
OTHER = 667999
CHAT = 777667

T0 = datetime.datetime(
    2026, 12, 7, 12, 0,
    tzinfo=datetime.timezone.utc).timestamp()
STEP = 3600.0


def clean_all():
    with bot.db() as c:
        c.execute("DELETE FROM honor_results")


def log(uid, program, outcome, ts):
    res = bot.honor_log_result(
        uid, program, outcome, now=ts)
    assert res.get("ok") and not res.get(
        "duplicate_tap"), res
    return res


def seed_student(uid, outcomes, first_ts,
                 program="ProgX"):
    for i, outcome in enumerate(outcomes):
        log(uid, program, outcome,
            first_ts + i * STEP)


def seed_all():
    seed_student(
        A, ["accepted", "accepted", "accepted"],
        T0, program="ProgX")
    log(A, "ProgY", "informative", T0 + 3 * STEP)
    log(A, "ProgY", "accepted", T0 + 4 * STEP)
    seed_student(
        B, ["accepted", "accepted", "rejected",
            "accepted", "accepted"], T0 + 100)
    seed_student(
        E, ["accepted", "accepted", "informative",
            "accepted", "accepted"], T0 + 200)
    seed_student(
        C, ["accepted"] * 4, T0 + 300)
    seed_student(
        D, ["accepted", "rejected"], T0 + 400)


class TestFormulas(unittest.TestCase):

    def setUp(self):
        clean_all()
        seed_all()

    def test_stats_student_a(self):
        st = bot.honor_stats(A)
        self.assertEqual(st["decided"], 5)
        self.assertEqual(st["accepted"], 4)
        self.assertEqual(st["counts"]["duplicate"], 0)
        self.assertEqual(st["counts"]["informative"], 1)
        self.assertEqual(st["counts"]["rejected"], 0)
        self.assertEqual(st["rate"], 80.0)
        # best (3) diverges from current (1):
        # the informative breaks the run.
        self.assertEqual(st["current_streak"], 1)
        self.assertEqual(st["best_streak"], 3)

    def test_stats_students_b_e_c(self):
        stb = bot.honor_stats(B)
        self.assertEqual(
            (stb["rate"], stb["current_streak"],
             stb["best_streak"]), (80.0, 2, 2))
        ste = bot.honor_stats(E)
        self.assertEqual(
            (ste["rate"], ste["current_streak"],
             ste["best_streak"]), (80.0, 2, 2))
        stc = bot.honor_stats(C)
        self.assertEqual(
            (stc["decided"], stc["rate"],
             stc["current_streak"]), (4, 100.0, 4))

    def test_streak_units(self):
        f = bot._honor_streaks
        self.assertEqual(f([]), (0, 0))
        self.assertEqual(f(["accepted"]), (1, 1))
        self.assertEqual(f(["rejected"]), (0, 0))
        self.assertEqual(
            f(["accepted", "accepted",
               "informative", "accepted"]), (1, 2))

    def test_duplicate_breaks_streak(self):
        # a duplicate means someone else was
        # faster — it breaks the clean run.
        self.assertEqual(
            bot._honor_streaks(
                ["accepted", "accepted",
                 "duplicate"]), (0, 2))
        self.assertEqual(
            bot._honor_streaks(
                ["accepted", "duplicate",
                 "accepted", "accepted"]), (2, 2))

    def test_myrecord_card_a(self):
        card = bot.myrecord_card(A)
        self.assertIn("المسجّلة: 5 نتيجة", card)
        self.assertIn("✅ مقبول/مدفوع: 4", card)
        self.assertIn("ℹ️ معلوماتي/غير منطبق: 1",
                      card)
        self.assertIn("نسبة القبول: 80.0٪", card)
        self.assertIn("السلسلة النظيفة الحالية: 1",
                      card)
        self.assertIn("أطول سلسلة: 3", card)
        # per-program breakdown, most-logged first
        ix = card.index("«ProgX»")
        iy = card.index("«ProgY»")
        self.assertLess(ix, iy)
        self.assertIn("«ProgX»: 3 نتيجة (مقبولة 3)",
                      card)
        self.assertIn("«ProgY»: 2 نتيجة (مقبولة 1)",
                      card)
        self.assertIn("يصرّح بها الطلاب أنفسهم",
                      card)
        self.assertIn("ليست تحققاً من أي منصة",
                      card)

    def test_myrecord_empty(self):
        card = bot.myrecord_card(OTHER)
        self.assertIn("لم تسجّل أي نتيجة بعد", card)
        self.assertIn("/logresult", card)
        self.assertIn("يصرّح بها الطلاب أنفسهم",
                      card)


class TestBoard(unittest.TestCase):

    def setUp(self):
        clean_all()
        seed_all()

    def test_floor_boundary(self):
        rows = bot.honor_board_rows()
        uids = [r["user_id"] for r in rows]
        self.assertNotIn(D, uids)  # 2 decided
        log(D, "ProgX", "accepted", T0 + 99999)
        rows = bot.honor_board_rows()
        uids = [r["user_id"] for r in rows]
        self.assertIn(D, uids)  # 3 decided now

    def test_ranking_order_all_tiebreakers(self):
        rows = bot.honor_board_rows()
        self.assertEqual(
            [r["user_id"] for r in rows],
            [C, B, E, A])

    def test_board_card(self):
        card = bot.honorboard_card()
        self.assertIn("لوحة الشرف المقلوبة", card)
        self.assertIn(
            "لا تُرتّب بعدد الإرسالات — تُرتّب "
            "بنسبة القبول والنظافة", card)
        self.assertIn("يصرّح بها الطلاب أنفسهم",
                      card)
        self.assertIn("/leaderboard", card)
        # order of tags in the rendered card
        order = [card.index(bot._leaderboard_tag(u))
                 for u in (C, B, E, A)]
        self.assertEqual(order, sorted(order))
        self.assertIn("قبول 100.0٪", card)
        self.assertIn("مقبولة 4 من 5", card)

    def test_board_anonymized(self):
        card = bot.honorboard_card()
        for uid in (A, B, C, D, E):
            self.assertNotIn(str(uid), card)
        self.assertIn("طالب #", card)
        # no program names on the board either
        self.assertNotIn("ProgX", card)
        self.assertNotIn("ProgY", card)

    def test_board_viewer_marks_and_ineligible(self):
        card = bot.honorboard_card(viewer_id=C)
        tag = bot._leaderboard_tag(C)
        line = [ln for ln in card.split("\n")
                if tag in ln][0]
        self.assertIn("(أنت)", line)
        card_d = bot.honorboard_card(viewer_id=D)
        self.assertIn("سجّل 3 نتائج على الأقل",
                      card_d)
        self.assertIn("عندك الآن 2 محسومة", card_d)
        card_o = bot.honorboard_card(viewer_id=OTHER)
        self.assertIn("لم تسجّل أي نتيجة بعد",
                      card_o)

    def test_board_empty_state(self):
        clean_all()
        card = bot.honorboard_card()
        self.assertIn("لا طالب مؤهلاً بعد", card)

    def test_rank_line_outside_top10(self):
        # 11 more eligible students, all rate
        # 100 / streak 3: C stays #1 (streak 4),
        # they take #2..#12, then B, E, A ->
        # A is #15 of 15 eligible.
        for i in range(11):
            seed_student(
                667100 + i, ["accepted"] * 3,
                T0 + 10000 + i * 10000)
        rows = bot.honor_board_rows()
        self.assertEqual(len(rows), 15)
        self.assertEqual(rows[0]["user_id"], C)
        self.assertEqual(rows[-1]["user_id"], A)
        card = bot.honorboard_card(viewer_id=A)
        self.assertIn("ترتيبك #15 من 15", card)
        self.assertEqual(card.count("طالب #"), 10)


class TestLogging(unittest.TestCase):

    def setUp(self):
        clean_all()

    def test_log_and_rows(self):
        res = bot.honor_log_result(
            A, "ProgX", "accepted", now=T0)
        self.assertTrue(res["ok"])
        self.assertFalse(res["duplicate_tap"])
        rows = bot.honor_rows_for(A)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["program"], "ProgX")
        self.assertEqual(rows[0]["outcome"],
                         "accepted")

    def test_program_trimmed(self):
        bot.honor_log_result(
            A, "  ProgX  ", "accepted", now=T0)
        rows = bot.honor_rows_for(A)
        self.assertEqual(rows[0]["program"], "ProgX")

    def test_validation(self):
        self.assertIn("error", bot.honor_log_result(
            A, "   ", "accepted", now=T0))
        self.assertIn("error", bot.honor_log_result(
            A, "x" * 41, "accepted", now=T0))
        self.assertIn("error", bot.honor_log_result(
            A, "ProgX", "paid", now=T0))
        res = bot.honor_log_result(
            A, "x" * 40, "accepted", now=T0)
        self.assertTrue(res["ok"])
        self.assertEqual(bot.honor_rows_for(A)[0]
                         ["program"], "x" * 40)

    def test_double_tap_guard(self):
        bot.honor_log_result(
            A, "ProgX", "accepted", now=T0)
        res = bot.honor_log_result(
            A, "ProgX", "accepted", now=T0 + 30)
        self.assertTrue(res["duplicate_tap"])
        self.assertEqual(
            len(bot.honor_rows_for(A)), 1)
        # exactly at the window edge it counts
        res = bot.honor_log_result(
            A, "ProgX", "accepted", now=T0 + 60)
        self.assertFalse(res["duplicate_tap"])
        self.assertEqual(
            len(bot.honor_rows_for(A)), 2)
        # different outcome inside the window
        res = bot.honor_log_result(
            A, "ProgX", "rejected", now=T0 + 70)
        self.assertFalse(res["duplicate_tap"])
        # different program inside the window
        res = bot.honor_log_result(
            A, "ProgY", "accepted", now=T0 + 80)
        self.assertFalse(res["duplicate_tap"])
        self.assertEqual(
            len(bot.honor_rows_for(A)), 4)

    def test_confirmation_cards(self):
        bot.honor_log_result(
            A, "ProgX", "accepted", now=T0)
        card = bot.honor_log_card(
            A, "ProgX", "accepted")
        self.assertIn("سُجّلت النتيجة", card)
        self.assertIn("✅ مقبول/مدفوع", card)
        self.assertIn("نسبة القبول 100.0٪", card)
        self.assertIn("يصرّح بها الطلاب أنفسهم",
                      card)
        dup = bot.honor_log_card(
            A, "ProgX", "accepted",
            duplicate_tap=True)
        self.assertIn("ضغطة مكررة", dup)
        self.assertIn("لم تُحسَب مرتين", dup)


class TestNonLeak(unittest.TestCase):

    def setUp(self):
        clean_all()
        seed_all()

    def test_raw_log_is_own_only(self):
        self.assertEqual(bot.honor_rows_for(OTHER),
                         [])
        st = bot.honor_stats(OTHER)
        self.assertEqual(st["total"], 0)
        card = bot.myrecord_card(OTHER)
        self.assertNotIn("ProgX", card)
        self.assertNotIn("ProgY", card)

    def test_leaderboard_untouched(self):
        # the learning-points board keeps its
        # own semantics and header.
        card = bot.leaderboard_card()
        self.assertIn("لوحة الشرف — طلاب الأمن",
                      card)
        self.assertNotIn("مقلوبة", card)


class TestHandlers(unittest.TestCase):

    def setUp(self):
        clean_all()
        bot.STATE.pop(CHAT, None)
        self.sent = []
        self._send = bot.send
        self._send_long = bot.send_long
        bot.send = lambda cid, text, markup=None: \
            self.sent.append((cid, text, markup))
        bot.send_long = lambda cid, text, \
            markup=None: self.sent.append(
                (cid, text, markup))

    def tearDown(self):
        bot.send = self._send
        bot.send_long = self._send_long

    def msg(self, text, uid=A):
        return {"chat": {"id": CHAT},
                "from": {"id": uid}, "text": text}

    def texts(self):
        return [t for _c, t, _m in self.sent]

    def test_two_step_button_logging_flow(self):
        bot.handle_message(self.msg("/logresult"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "logresult_await_program")
        self.assertTrue(any(
            "سجّل نتيجة تقرير" in t
            for t in self.texts()))
        bot.handle_message(self.msg("ProgX"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "logresult_await_outcome")
        self.assertEqual(
            bot.STATE[CHAT]["program"], "ProgX")
        markup = self.sent[-1][2]
        datas = [btn["callback_data"] for row in
                 markup["inline_keyboard"]
                 for btn in row]
        self.assertIn("honor_log:accepted", datas)
        self.assertIn("honor_log:rejected", datas)
        with mock.patch.object(bot, "tg",
                               lambda *a, **k: {}):
            bot.handle_callback({
                "id": "cb1",
                "data": "honor_log:accepted",
                "from": {"id": A},
                "message": {"chat": {"id": CHAT}}})
        self.assertTrue(any(
            "سُجّلت النتيجة" in t
            for t in self.texts()))
        self.assertNotIn(CHAT, bot.STATE)
        rows = bot.honor_rows_for(A)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["outcome"],
                         "accepted")

    def test_one_shot_command(self):
        bot.handle_message(
            self.msg("/logresult ProgY"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "logresult_await_outcome")
        self.assertEqual(
            bot.STATE[CHAT]["program"], "ProgY")

    def test_long_name_rejected_both_paths(self):
        bot.handle_message(
            self.msg("/logresult " + "x" * 41))
        self.assertTrue(any(
            "أطول من 40" in t for t in self.texts()))
        self.assertNotIn(CHAT, bot.STATE)
        bot.handle_message(self.msg("/logresult"))
        bot.handle_message(self.msg("x" * 41))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "logresult_await_program")
        bot.handle_message(self.msg("ProgZ"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "logresult_await_outcome")

    def test_callback_without_session(self):
        with mock.patch.object(bot, "tg",
                               lambda *a, **k: {}):
            bot.handle_callback({
                "id": "cb2",
                "data": "honor_log:accepted",
                "from": {"id": A},
                "message": {"chat": {"id": CHAT}}})
        self.assertTrue(any(
            "لا جلسة تسجيل نشطة" in t
            for t in self.texts()))
        self.assertEqual(bot.honor_rows_for(A), [])

    def test_myrecord_and_honorboard_commands(self):
        seed_all()
        bot.handle_message(self.msg("/myrecord"))
        self.assertTrue(any(
            "سجلّي" in t and "80.0٪" in t
            for t in self.texts()))
        self.sent.clear()
        bot.handle_message(self.msg("/honorboard"))
        self.assertTrue(any(
            "لوحة الشرف المقلوبة" in t
            for t in self.texts()))

    def test_main_menu_callbacks(self):
        seed_all()
        with mock.patch.object(bot, "tg",
                               lambda *a, **k: {}):
            bot.handle_callback({
                "id": "cb3", "data": "honorboard_card",
                "from": {"id": A},
                "message": {"chat": {"id": CHAT}}})
            bot.handle_callback({
                "id": "cb4", "data": "logresult_card",
                "from": {"id": A},
                "message": {"chat": {"id": CHAT}}})
        self.assertTrue(any(
            "لوحة الشرف المقلوبة" in t
            for t in self.texts()))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "logresult_await_program")

    def test_version_catalog_keyboard(self):
        self.assertEqual(bot.BOT_VERSION, "v12.103")
        self.assertIn("(61) لوحة الشرف المقلوبة",
                      bot.CATALOG_NOTE)
        flat = [btn["callback_data"] for row in
                bot.MAIN_KB["inline_keyboard"]
                for btn in row]
        self.assertIn("honorboard_card", flat)
        self.assertIn("logresult_card", flat)


if __name__ == "__main__":
    unittest.main()
