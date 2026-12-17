# -*- coding: utf-8 -*-
"""Tests for bot v12.112 — investigator case auto-registration.

Live defect (Mohamed, 2026-12-17): checking @basmatoufq_2026
produced the evidence bundle, but card 10 said 0 registered
cases, because the one-link/two-link path never registered a
case (only the queue and a manual button did). Now every check
registers/updates its case immediately; re-checking the same
account updates the existing row instead of duplicating it.
No network: public measurement/send are faked.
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
os.environ.pop("DATABASE_URL", None)
os.environ.pop("INVESTIGATOR_ENABLED", None)

import bot  # noqa: E402

CHAT = 777111
USER = 555311
ROOT = os.path.join(os.path.dirname(__file__), "..")

RICH = {
    "state": "found", "http_status": 200,
    "source": "قياس عام تجريبي",
    "name": "Official Support",
    "bio": "اربح هدية مجانية تواصل واتساب للربح "
           "https://bit.ly/x",
    "texts": ["giveaway free iphone claim your prize"],
    "captions": ["اربح جائزة كبيرة اليوم معنا الآن فورًا"],
    "profile": {"counts": {"متابِعون": 5, "يتابع": 3000}},
    "fingerprint": {"tiktok": "found", "x": "not_found"},
    "similar": [{"handle": "official.support1",
                 "state": "found"}],
}


class CaseAutoRegistration(unittest.TestCase):
    def setUp(self):
        self.sent = []
        self.docs = []
        bot._INV_SESSIONS.clear()
        bot.STATE.pop(CHAT, None)
        with bot.db() as conn:
            conn.execute("DELETE FROM inv_cases "
                         "WHERE user_id=?", (USER,))

    def _run_message(self, text):
        def send(chat_id, text, reply_markup=None):
            self.sent.append(text)

        def send_long(chat_id, text, reply_markup=None):
            self.sent.append(text)

        def send_document(chat_id, filename, data,
                          caption=None):
            self.docs.append((filename, data))

        patches = [mock.patch.object(bot, "send", send),
                   mock.patch.object(bot, "send_long",
                                     send_long),
                   mock.patch.object(bot, "send_document",
                                     send_document)]
        for patch in patches:
            patch.start()
        try:
            with mock.patch.object(
                    bot, "_inv_public",
                    side_effect=lambda p, u: dict(RICH)), \
                    mock.patch.object(
                        bot, "castle_accounts",
                        return_value=[]), \
                    mock.patch.object(
                        bot, "link_collect",
                        return_value={"ok": False}):
                bot.investigator_message_step(
                    {}, CHAT, USER,
                    {"step": "inv_await_target"}, text)
        finally:
            for patch in patches:
                patch.stop()

    def test_version_catalog(self):
        self.assertEqual(bot.BOT_VERSION, "v12.112")
        self.assertIn("يسجّل قضيته مُجهَّزة فورًا",
                      bot.CATALOG_NOTE)
        self.assertIn("لا تكررها", bot.CATALOG_NOTE)

    def test_one_link_registers_case_shown_in_card10(self):
        self._run_message(
            "https://www.instagram.com/basmatoufq_2026")
        cases = bot._inv_cases(USER, 10)
        self.assertEqual(len(cases), 1)
        self.assertEqual(cases[0]["status"], "prepared")
        self.assertEqual(cases[0]["platform"], "instagram")
        joined = "\n".join(self.sent)
        self.assertIn("مُجهَّزة ومسجلة في المتابع", joined)
        self.assertIn("قضايا مسجلة 1", joined)
        self.assertIn("قضايا مسجلة: 1", joined)
        self.assertIn("مُجهَّزة (لم تُرسل بعد): 1", joined)
        self.assertNotIn("قضايا مسجلة: 0", joined)

    def test_recheck_updates_not_duplicates(self):
        self._run_message(
            "https://www.instagram.com/basmatoufq_2026")
        first = bot._inv_cases(USER, 10)
        self.assertEqual(len(first), 1)
        # owner advanced the status; re-check must keep it
        with bot.db() as conn:
            conn.execute(
                "UPDATE inv_cases SET status='submitted',"
                " score=1 WHERE id=?", (first[0]["id"],))
        self.sent.clear()
        self._run_message(
            "https://www.instagram.com/basmatoufq_2026")
        cases = bot._inv_cases(USER, 10)
        self.assertEqual(len(cases), 1)
        self.assertEqual(cases[0]["id"], first[0]["id"])
        self.assertEqual(cases[0]["status"], "submitted")
        self.assertNotEqual(cases[0]["score"], 1)
        joined = "\n".join(self.sent)
        self.assertIn("قضايا مسجلة: 1", joined)

    def test_two_links_register_target_case(self):
        self._run_message(
            "https://www.instagram.com/official.support "
            "https://www.instagram.com/official_support")
        cases = bot._inv_cases(USER, 10)
        self.assertEqual(len(cases), 1)
        self.assertIn("official.support",
                      cases[0]["target_url"])
        joined = "\n".join(self.sent)
        self.assertIn("قضايا مسجلة: 1", joined)

    def test_queue_one_case_per_account_no_dupes(self):
        text = ("https://www.instagram.com/aaa1 "
                "https://www.instagram.com/bbb2 "
                "https://www.instagram.com/ccc3")
        self._run_message(text)
        self.assertEqual(len(bot._inv_cases(USER, 10)), 3)
        self._run_message(text)
        cases = bot._inv_cases(USER, 10)
        self.assertEqual(len(cases), 3)
        self.assertTrue(all(c["status"] == "prepared"
                            for c in cases))
        joined = "\n".join(self.sent)
        self.assertIn("قضايا مسجلة: 3", joined)


if __name__ == "__main__":
    unittest.main()
