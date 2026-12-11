"""Tests for bot v12.47 — «اختبرني» defensive quiz (/quiz).

Bank integrity (≥40 original questions, 4 options,
exactly one correct answer, an explanation each,
all eight academy domains covered, no attack-
execution content), the session flow (draw without
repetition, per-answer correction + explanation +
running score, stale-button guard, final verdict
with grade and academy study pointers), and best-
score storage through the training adapter
(game='quiz', clamped at the session length).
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

CHAT = 777047
UID = 4247


def _domain_indices(domain):
    return [i for i, q in enumerate(bot.QUIZ_BANK)
            if q["domain"] == domain]


class QuizBankTest(unittest.TestCase):
    def test_bank_size_and_shape(self):
        self.assertGreaterEqual(len(bot.QUIZ_BANK), 40)
        for q in bot.QUIZ_BANK:
            self.assertEqual(len(q["options"]), 4)
            self.assertEqual(
                len(set(q["options"])), 4,
                "options must be distinct")
            self.assertIn(q["answer"], range(4))
            self.assertTrue(q["q"].strip())
            self.assertTrue(q["why"].strip())
            self.assertIn(q["domain"], bot.QUIZ_DOMAINS)

    def test_all_eight_domains_covered(self):
        covered = {q["domain"] for q in bot.QUIZ_BANK}
        self.assertEqual(covered, set(bot.QUIZ_DOMAINS))
        for domain in bot.QUIZ_DOMAINS:
            self.assertGreaterEqual(
                len(_domain_indices(domain)), 4,
                f"domain {domain} too thin")

    def test_domains_map_to_academy_lessons(self):
        for domain, (label, lesson) in \
                bot.QUIZ_DOMAINS.items():
            self.assertIn(lesson, range(1, 9))
            self.assertTrue(label)
            self.assertTrue(
                bot.ACADEMY_LESSONS[lesson - 1]["title"])

    def test_no_attack_execution_content(self):
        banned = ("nmap -", "sqlmap", "msfconsole",
                  "hydra -", "john --", "hashcat -",
                  "ettercap", "burp suite", "استغل بنفسك")
        for q in bot.QUIZ_BANK:
            blob = q["q"] + " " + " ".join(q["options"])
            for bad in banned:
                self.assertNotIn(bad, blob.lower()
                                 if bad.isascii() else blob)

    def test_draw_without_repetition(self):
        import random
        for seed in (1, 7, 42):
            order = bot.quiz_draw(random.Random(seed))
            self.assertEqual(len(order),
                             bot.QUIZ_SESSION_LEN)
            self.assertEqual(len(set(order)),
                             bot.QUIZ_SESSION_LEN)
            for i in order:
                self.assertIn(i, range(len(bot.QUIZ_BANK)))


class QuizFlowTest(unittest.TestCase):
    def setUp(self):
        bot.STATE.pop(CHAT, None)

    def tearDown(self):
        bot.STATE.pop(CHAT, None)

    def _order_7_3(self):
        """10 questions: miss one phishing, one web,
        one access; answer the other 7 correctly."""
        order = (_domain_indices("phishing")[:1]
                 + _domain_indices("web")[:1]
                 + _domain_indices("access")[:1]
                 + _domain_indices("passwords")[:3]
                 + _domain_indices("sessions")[:2]
                 + _domain_indices("network")[:2])
        assert len(order) == 10
        return order

    def _answer(self, pos, right):
        sess = bot.STATE[CHAT]["quiz"]
        item = bot.QUIZ_BANK[sess["order"][pos]]
        opt = item["answer"] if right else \
            (item["answer"] + 1) % 4
        return bot.quiz_answer(CHAT, UID, pos, opt)

    def test_full_session_7_right_3_wrong(self):
        order = self._order_7_3()
        text, kb = bot.quiz_start(CHAT, UID, order=order)
        self.assertIn("اختبرني", text)
        self.assertIn("السؤال 1 من 10", text)
        flat = [b["callback_data"]
                for row in kb["inline_keyboard"] for b in row]
        self.assertIn("quiz_ans:0:0", flat)
        self.assertIn("quiz_quit", flat)
        # Q1 phishing — wrong
        text, kb = self._answer(0, right=False)
        self.assertIn("❌ ليست الصحيحة", text)
        self.assertIn("💡", text)
        self.assertIn("النتيجة حتى الآن: 0 من 1", text)
        self.assertIn("السؤال 2 من 10", text)
        # Q2 web — wrong, Q3 access — wrong
        self._answer(1, right=False)
        text, kb = self._answer(2, right=False)
        self.assertIn("النتيجة حتى الآن: 0 من 3", text)
        # Q4..Q10 — all right
        for pos in range(3, 9):
            text, kb = self._answer(pos, right=True)
            self.assertIn("✅ صحيح!", text)
        text, kb = self._answer(9, right=True)
        # final card
        self.assertIn("النتيجة النهائية", text)
        self.assertIn("درجتك: 7 من 10", text)
        self.assertIn("🌟 جيد جداً", text)
        self.assertIn("أفضل نتيجة لك: 7 من 10", text)
        # study pointers: lessons 1, 5, 6 in lesson order
        self.assertIn("الدرس 1:", text)
        self.assertIn("الدرس 5:", text)
        self.assertIn("الدرس 6:", text)
        self.assertNotIn("الدرس 2:", text)
        self.assertIn("لوحة صدارة بين المستخدمين", text)
        self.assertNotIn(CHAT, bot.STATE)
        # best score stored via the adapter
        self.assertEqual(
            bot.training_get_level(UID, "quiz"), 7)

    def test_best_score_only_moves_up(self):
        order = self._order_7_3()
        bot.quiz_start(CHAT, UID + 1, order=order)
        for pos in range(10):
            sess = bot.STATE[CHAT]["quiz"]
            item = bot.QUIZ_BANK[sess["order"][pos]]
            bot.quiz_answer(CHAT, UID + 1, pos,
                            item["answer"])
        self.assertEqual(
            bot.training_get_level(UID + 1, "quiz"), 10)
        bot.quiz_start(CHAT, UID + 1, order=order)
        for pos in range(10):
            sess = bot.STATE[CHAT]["quiz"]
            item = bot.QUIZ_BANK[sess["order"][pos]]
            bot.quiz_answer(CHAT, UID + 1, pos,
                            (item["answer"] + 1) % 4)
        self.assertEqual(
            bot.training_get_level(UID + 1, "quiz"), 10)

    def test_stale_button_reserves_current(self):
        order = self._order_7_3()
        bot.quiz_start(CHAT, UID, order=order)
        self._answer(0, right=True)
        # tap the FIRST question's button again
        text, kb = bot.quiz_answer(CHAT, UID, 0, 0)
        self.assertIn("من سؤال سابق", text)
        self.assertIn("السؤال 2 من 10", text)
        sess = bot.STATE[CHAT]["quiz"]
        self.assertEqual(sess["score"], 1)
        self.assertEqual(sess["pos"], 1)

    def test_answer_without_session(self):
        text, kb = bot.quiz_answer(CHAT, UID, 0, 0)
        self.assertIn("لا جلسة اختبار جارية", text)

    def test_perfect_run_no_study_pointers(self):
        order = self._order_7_3()
        bot.quiz_start(CHAT, UID + 2, order=order)
        for pos in range(10):
            sess = bot.STATE[CHAT]["quiz"]
            item = bot.QUIZ_BANK[sess["order"][pos]]
            text, kb = bot.quiz_answer(
                CHAT, UID + 2, pos, item["answer"])
        self.assertIn("درجتك: 10 من 10", text)
        self.assertIn("🏆 ممتاز", text)
        self.assertIn("لا مواضيع للمراجعة", text)


class QuizHandlerTest(unittest.TestCase):
    def setUp(self):
        bot.STATE.pop(CHAT, None)

    def tearDown(self):
        bot.STATE.pop(CHAT, None)

    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.103")

    def test_training_menu_button(self):
        flat = [b for row in bot.training_kb()["inline_keyboard"]
                for b in row]
        self.assertIn(("🎓 اختبرني", "quiz_start"),
                      [(b["text"], b["callback_data"])
                       for b in flat])

    def test_command_starts_session(self):
        msg = {"chat": {"id": CHAT}, "from": {"id": UID},
               "text": "/quiz"}
        with mock.patch.object(bot, "send") as send:
            bot.handle_message(msg)
        self.assertEqual(bot.STATE[CHAT]["step"],
                         "quiz_active")
        self.assertIn("السؤال 1 من 10",
                      send.call_args[0][1])

    def test_callback_answer_flow(self):
        bot.quiz_start(CHAT, UID,
                       order=self._order())
        cb = {"id": "1", "data": "quiz_ans:0:0",
              "message": {"chat": {"id": CHAT}},
              "from": {"id": UID}}
        with mock.patch.object(bot, "tg"), \
                mock.patch.object(bot, "send") as send:
            bot.handle_callback(cb)
        self.assertTrue(send.called)
        sess = bot.STATE.get(CHAT, {}).get("quiz")
        self.assertIsNotNone(sess)
        self.assertEqual(sess["pos"], 1)

    def _order(self):
        return _domain_indices("phishing")[:2] + \
            _domain_indices("passwords")[:8]

    def test_quit_clears_session(self):
        bot.quiz_start(CHAT, UID, order=self._order())
        cb = {"id": "2", "data": "quiz_quit",
              "message": {"chat": {"id": CHAT}},
              "from": {"id": UID}}
        with mock.patch.object(bot, "tg"), \
                mock.patch.object(bot, "send"):
            bot.handle_callback(cb)
        self.assertNotIn(CHAT, bot.STATE)


if __name__ == "__main__":
    unittest.main()
