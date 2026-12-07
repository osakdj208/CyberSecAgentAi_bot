"""Tests for bot v12.87 — «🌐 مترجم
ردود المحكّمين» (/triage), expert-list
stage E7: a LOCAL, deterministic
triager-reply translator. The student
pastes a triager/platform reply in
English; the bot classifies it against
a PUBLISHED ordered phrase-rule list,
explains it in Arabic, gives the next
move, and offers a blanks-only reply
template where a reply makes sense.

Pinned here: one canonical pasted
reply per class classified exactly
(with its matched phrases); the
published precedence — the acceptance
award/resolution phrases precede
everything, duplicate precedes the
needs-information phrases AND the
acceptance verification phrases («we
have verified this is a duplicate» is
a duplicate closure); case-insensitive
matching; the heuristic disclaimer
verbatim on every card; unclassified
honesty; the 8000-char analysis cap
declared when a longer paste is
truncated; templates carrying
[bracketed blanks] and NO invented
specifics (no CVE id, no URL, no
amount); the no-reply classes printing
«الأفضل غالباً: لا ترد» instead of a
template; the pasted text never
stored (adapter spy sees zero writes
on the card paths, and a whole-DB
scan plus the delivered texts never
contain a sentinel embedded in the
paste); and the handler flows
(one-shot with text, one-shot bare
opening the two-step state, the menu
button then a pasted reply).
"""
import os
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, os.path.join(
    os.path.dirname(__file__), ".."))
os.environ.setdefault("ENGINE_API_TOKEN", "test")
os.environ.setdefault("SCAN_APPROVAL_SECRET", "s" * 40)
_fd, _DB = tempfile.mkstemp(suffix=".sqlite3")
os.close(_fd)
os.environ["BOT_DB_PATH"] = _DB

import bot  # noqa: E402

USER = 871001
CHAT = 877871

SENTINEL = "ZQXWSENTINEL9871"

REPLY_ACCEPTED_STRONG = (
    "Great find! A bounty was awarded "
    "for this report, and it has been "
    "marked as resolved.")
REPLY_ACCEPTED_VERIFY = (
    "Thank you for the detailed report. "
    "We have verified the issue and our "
    "team is working on a fix.")
REPLY_DUPLICATE = (
    "Thanks for submitting. "
    "Unfortunately this is a duplicate "
    "of an earlier submission that was "
    "already reported by another "
    "researcher.")
REPLY_NEEDS_INFO = (
    "Thank you for your report. We "
    "were unable to reproduce the issue "
    "on our side. Could you provide "
    "more information, including the "
    "exact steps to reproduce?")
REPLY_OUT_OF_SCOPE = (
    "This asset is out of scope for "
    "this program, so we are closing "
    "the report.")
REPLY_POLICY = (
    "This is a known issue that we "
    "track internally as an accepted "
    "risk; it concerns a missing "
    "security header, which we treat "
    "as a best practice item.")
REPLY_NOT_APPLICABLE = (
    "We are closing this report as "
    "N/A. The described behavior does "
    "not pose a security risk and "
    "shows no security impact.")
REPLY_INFORMATIVE = (
    "Thanks for reaching out. This is "
    "working as intended and reflects "
    "the expected behavior of the "
    "feature, so we will close this as "
    "informative.")
REPLY_UNCLASSIFIED = (
    "Hello, your report has been "
    "received and assigned to the "
    "appropriate team. We will update "
    "you once there is news.")


# ------------------------- classification

class ClassifyTest(unittest.TestCase):

    def key(self, text):
        result = bot.triage_classify(text)
        return result["key"] if result else None

    def test_accepted_strong(self):
        result = bot.triage_classify(
            REPLY_ACCEPTED_STRONG)
        self.assertEqual(result["key"],
                         "accepted")
        self.assertEqual(
            result["phrases"],
            ["bounty awarded",
             "marked as resolved"])

    def test_accepted_verify_only(self):
        result = bot.triage_classify(
            REPLY_ACCEPTED_VERIFY)
        self.assertEqual(result["key"],
                         "accepted")
        self.assertEqual(result["phrases"],
                         ["we have verified"])

    def test_duplicate(self):
        result = bot.triage_classify(
            REPLY_DUPLICATE)
        self.assertEqual(result["key"],
                         "duplicate")
        self.assertEqual(
            result["phrases"],
            ["duplicate", "already reported"])

    def test_needs_info(self):
        result = bot.triage_classify(
            REPLY_NEEDS_INFO)
        self.assertEqual(result["key"],
                         "needs_info")
        self.assertEqual(
            result["phrases"],
            ["could you provide",
             "more information",
             "steps to reproduce"])

    def test_out_of_scope(self):
        result = bot.triage_classify(
            REPLY_OUT_OF_SCOPE)
        self.assertEqual(result["key"],
                         "out_of_scope")
        self.assertEqual(result["phrases"],
                         ["out of scope"])

    def test_policy(self):
        result = bot.triage_classify(
            REPLY_POLICY)
        self.assertEqual(result["key"],
                         "policy")
        self.assertIn("known issue",
                      result["phrases"])
        self.assertIn("accepted risk",
                      result["phrases"])

    def test_not_applicable(self):
        result = bot.triage_classify(
            REPLY_NOT_APPLICABLE)
        self.assertEqual(result["key"],
                         "not_applicable")
        self.assertIn("n/a",
                      result["phrases"])
        self.assertIn("does not pose",
                      result["phrases"])

    def test_informative(self):
        result = bot.triage_classify(
            REPLY_INFORMATIVE)
        self.assertEqual(result["key"],
                         "informative")
        self.assertEqual(
            result["phrases"],
            ["informative",
             "working as intended",
             "expected behavior"])

    def test_unclassified(self):
        result = bot.triage_classify(
            REPLY_UNCLASSIFIED)
        self.assertEqual(result["key"],
                         "unclassified")
        self.assertEqual(result["phrases"],
                         [])

    def test_case_insensitive(self):
        self.assertEqual(
            self.key("DUPLICATE OF #123 — "
                     "ALREADY REPORTED."),
            "duplicate")
        self.assertEqual(
            self.key("OUT OF SCOPE."),
            "out_of_scope")

    def test_empty_is_none(self):
        self.assertIsNone(
            bot.triage_classify(""))
        self.assertIsNone(
            bot.triage_classify("   \n "))
        self.assertIsNone(
            bot.triage_classify(None))


# ------------------------- precedence

class PrecedenceTest(unittest.TestCase):

    def test_duplicate_beats_needs_info(self):
        text = (
            "This submission is a "
            "duplicate of #4412. If you "
            "believe it is different, "
            "could you provide more "
            "information about the "
            "difference?")
        result = bot.triage_classify(text)
        self.assertEqual(result["key"],
                         "duplicate")
        self.assertNotIn(
            "could you provide",
            result["phrases"])

    def test_duplicate_beats_verify(self):
        text = (
            "We have verified that this "
            "report is a duplicate of an "
            "existing submission.")
        result = bot.triage_classify(text)
        self.assertEqual(result["key"],
                         "duplicate")

    def test_award_beats_duplicate(self):
        text = (
            "A bounty was awarded to the "
            "original researcher; your "
            "report is a duplicate of "
            "that submission.")
        result = bot.triage_classify(text)
        self.assertEqual(result["key"],
                         "accepted")


# ------------------------- the card

class CardTest(unittest.TestCase):

    def test_duplicate_card_shape(self):
        card = bot.triage_card_lookup(
            REPLY_DUPLICATE)
        self.assertIn("🌐 مترجم ردود المحكّمين",
                      card)
        self.assertIn("🔁 مكرّر (Duplicate)",
                      card)
        self.assertIn("دلّت عليه العبارات:",
                      card)
        self.assertIn("«duplicate»", card)
        self.assertIn(
            "⚠️ تصنيف آلي بالعبارات — قد "
            "يخطئ، الحكم النهائي لقراءتك.",
            card)
        self.assertIn("📌 ماذا يعني؟", card)
        self.assertIn("👣 خطوتك التالية",
                      card)
        self.assertIn("/logresult", card)
        self.assertIn("✉️ قالب ردّ مقترح",
                      card)
        self.assertIn(
            "النصّ الذي ألصقته لا يُخزَّن "
            "ولا يُسجَّل.", card)

    def test_unclassified_card_honest(self):
        card = bot.triage_card_lookup(
            REPLY_UNCLASSIFIED)
        self.assertIn("❔ لم يُصنَّف آلياً",
                      card)
        self.assertNotIn("دلّت عليه العبارات:",
                         card)
        self.assertIn("اقرأه كاملاً", card)

    def test_empty_card(self):
        card = bot.triage_card_lookup("   ")
        self.assertIn("لم يصلني نصّ", card)

    def test_truncation_declared(self):
        text = "duplicate " + "x" * 9000
        card = bot.triage_card_lookup(text)
        self.assertIn("🔁 مكرّر (Duplicate)",
                      card)
        self.assertIn("حُلّل أول 8000 حرف",
                      card)

    def test_no_reply_classes(self):
        for text in (REPLY_POLICY,
                     REPLY_INFORMATIVE,
                     REPLY_UNCLASSIFIED):
            card = bot.triage_card_lookup(text)
            self.assertIn("الأفضل غالباً",
                          card)
            self.assertNotIn(
                "✉️ قالب ردّ مقترح", card)

    def test_template_classes_have_blanks(self):
        for text in (REPLY_ACCEPTED_STRONG,
                     REPLY_DUPLICATE,
                     REPLY_NEEDS_INFO,
                     REPLY_OUT_OF_SCOPE,
                     REPLY_NOT_APPLICABLE):
            card = bot.triage_card_lookup(text)
            self.assertIn("✉️ قالب ردّ مقترح",
                          card)
            self.assertIn("[", card)
            self.assertIn("]", card)


# ------------------------- templates

class TemplateTest(unittest.TestCase):

    def test_templates_have_no_invented_specifics(self):
        for key, info in \
                bot._TRIAGE_CLASSES.items():
            template = info["template"]
            if template is None:
                continue
            self.assertIn("[", template, key)
            self.assertNotIn("CVE-", template,
                             key)
            self.assertNotIn("http", template,
                             key)
            self.assertNotIn("www.", template,
                             key)
            self.assertNotIn("$", template,
                             key)

    def test_no_reply_templates_are_none(self):
        for key in ("policy", "informative",
                    "unclassified"):
            self.assertIsNone(
                bot._TRIAGE_CLASSES[key]
                ["template"])


# ------------------------- privacy

class _SpyConn:

    def __init__(self, real, log):
        self._real = real
        self._log = log

    def __enter__(self):
        self._real.__enter__()
        return self

    def __exit__(self, *a):
        return self._real.__exit__(*a)

    def execute(self, sql, params=()):
        self._log.append(sql)
        return self._real.execute(sql, params)


def db_contains(needle):
    with bot.db() as c:
        tables = [r[0] for r in c.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type='table'")]
        for name in tables:
            rows = c.execute(
                f'SELECT * FROM "{name}"'
            ).fetchall()
            for row in rows:
                if needle in str(row):
                    return True
    return False


class PrivacyTest(unittest.TestCase):

    PASTE = (
        "This report is a duplicate of "
        "an earlier one. Reference "
        + SENTINEL + ".")

    def test_no_writes_on_card_paths(self):
        log = []
        real_db = bot.db

        def spy_db(*a, **k):
            return _SpyConn(real_db(*a, **k),
                            log)

        with mock.patch.object(bot, "db",
                               spy_db):
            for text in (
                    REPLY_ACCEPTED_STRONG,
                    REPLY_DUPLICATE,
                    REPLY_NEEDS_INFO,
                    REPLY_POLICY,
                    REPLY_UNCLASSIFIED,
                    self.PASTE):
                bot.triage_card_lookup(text)
        writes = [s for s in log
                  if s.strip().split(
                      " ", 1)[0].upper()
                  in ("INSERT", "UPDATE",
                      "DELETE", "REPLACE")]
        self.assertEqual(writes, [])

    def test_paste_never_stored_or_echoed(self):
        card = bot.triage_card_lookup(
            self.PASTE)
        self.assertIn("🔁 مكرّر (Duplicate)",
                      card)
        self.assertNotIn(SENTINEL, card)
        self.assertFalse(
            db_contains(SENTINEL))


# ------------------------- handler flows

class HandlerFlowTest(unittest.TestCase):

    def setUp(self):
        bot.STATE.clear()
        self.sent = []
        self._send = bot.send
        self._send_long = bot.send_long

        def fake_send(cid, text, markup=None):
            self.sent.append((cid, text, markup))

        def fake_long(cid, text, markup=None):
            self.sent.append((cid, text, markup))

        bot.send = fake_send
        bot.send_long = fake_long

    def tearDown(self):
        bot.send = self._send
        bot.send_long = self._send_long
        bot.STATE.clear()

    def msg(self, text, uid=USER):
        return {"chat": {"id": CHAT},
                "from": {"id": uid},
                "text": text}

    def cb(self, data, uid=USER):
        with mock.patch.object(
                bot, "tg", lambda *a, **k: {}):
            bot.handle_callback({
                "id": "cbx", "data": data,
                "from": {"id": uid},
                "message": {
                    "chat": {"id": CHAT}}})

    def texts(self):
        return [t for _c, t, _m in self.sent]

    def test_one_shot_with_text(self):
        bot.handle_message(self.msg(
            "/triage " + REPLY_DUPLICATE))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "🔁 مكرّر (Duplicate)" in t
            for t in self.texts()))

    def test_one_shot_bare_opens_state(self):
        bot.handle_message(self.msg("/triage"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "triage_await_reply")
        self.assertTrue(any(
            "مترجم ردود المحكّمين" in t
            for t in self.texts()))

    def test_button_then_paste(self):
        self.cb("triage_card")
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "triage_await_reply")
        bot.handle_message(
            self.msg(REPLY_NEEDS_INFO))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "❓ يحتاج مزيداً من المعلومات"
            in t for t in self.texts()))

    def test_paste_not_echoed_in_flow(self):
        bot.handle_message(self.msg(
            "/triage " + PrivacyTest.PASTE))
        for t in self.texts():
            self.assertNotIn(SENTINEL, t)
        self.assertFalse(
            db_contains(SENTINEL))


# ------------------------- wiring

class CatalogAndVersionTest(unittest.TestCase):

    def test_version(self):
        self.assertEqual(bot.BOT_VERSION,
                         "v12.100")

    def test_catalog_item(self):
        self.assertIn(
            "(86) مترجم ردود المحكّمين",
            bot.CATALOG_NOTE)

    def test_keyboard_button(self):
        flat = [item for row in
                bot.MAIN_KB["inline_keyboard"]
                for item in row]
        callbacks = {item["callback_data"]
                     for item in flat}
        self.assertIn("triage_card", callbacks)
        texts = {item["text"] for item in flat}
        self.assertIn(
            "🌐 مترجم ردود المحكّمين",
            texts)


if __name__ == "__main__":
    unittest.main()
