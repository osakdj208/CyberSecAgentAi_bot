"""Tests for bot v12.106 — link-only 100 tools in both castles.

Mohammed + students decision: link/@name + «✅ هذا حسابي» alone
opens all 50 + 50 tools. No archive/bio-code/screenshot/file is
ever required; archive is an optional deepening button. Deep
private data never appears from a link and is never invented —
cards declare that honestly. No real platform is touched
(social_identity mocked to a blocked/unknown measurement).
"""
import json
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

import bot  # noqa: E402
import castle2  # noqa: E402

CHAT = 777106
USER = 555306
ROOT = os.path.join(os.path.dirname(__file__), "..")
FORBIDDEN = ("ارفع أرشيفك أولًا", "ارفع أرشيفك أولا",
             "يُفتح برفع أرشيفك", "تُفتح برفع أرشيفك",
             "الأحمر ينتظر أرشيفك", "الحساسة تُفتح بأرشيفك",
             "رمز مؤقت في البايو", "ضع الرمز في البايو")


def _buttons(kb):
    out = []
    for row in (kb or {}).get("inline_keyboard", []) \
            if isinstance(kb, dict) else []:
        for b in row:
            out.append((b.get("text", ""), b.get("callback_data", "")))
    return out


class LinkOnly100(unittest.TestCase):
    def setUp(self):
        self.sent = []
        self.docs = []
        bot.STATE.pop(CHAT, None)
        bot._CASTLE_FACTS.pop(USER, None)
        with bot.db() as conn:
            for table in ("castle_accounts", "castle_checks",
                          "castle2_summaries", "castle2_answers",
                          "castle_snapshots", "castle_alerts"):
                try:
                    conn.execute(
                        f"DELETE FROM {table} WHERE user_id=?",
                        (USER,))
                except Exception:
                    pass
        patches = [
            mock.patch.object(
                bot, "send",
                lambda cid, text, kb=None, **k:
                self.sent.append((cid, text, kb))),
            mock.patch.object(
                bot, "send_long",
                lambda cid, text, kb=None, **k:
                self.sent.append((cid, text, kb))),
            mock.patch.object(
                bot, "send_document",
                lambda cid, fn, data, caption=None, **k:
                self.docs.append((fn, data, caption))),
            mock.patch.object(
                bot, "social_identity",
                lambda parsed, **k: {"state": "unknown",
                                     "name": "", "texts": [],
                                     "profile": {}}),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def _all_text(self):
        return "\n".join(t for _c, t, _k in self.sent)

    def _register_link_only(self):
        bot.castle_register_account(USER, "instagram",
                                    "haris.test", "self_declared_link")

    def _answer_castle1(self, tool_no):
        for _ in range(4):
            cbs = [cb for _t, cb in _buttons(self.sent[-1][2])
                   if cb.startswith("castle:ans:")]
            if not cbs:
                return
            bot.castle_callback(CHAT, USER, cbs[0])

    def _answer_castle2(self, tool_no):
        for _ in range(6):
            cbs = [cb for _t, cb in _buttons(self.sent[-1][2])
                   if cb.startswith("castle2:ans:")]
            if not cbs:
                return
            bot.castle2_callback(CHAT, USER, cbs[0])

    def test_version_and_catalog_link_only(self):
        self.assertEqual(bot.BOT_VERSION, "v12.108")
        self.assertIn("بالرابط فقط", bot.CATALOG_NOTE)
        self.assertIn("50 من المئة", bot.CATALOG_NOTE)

    def test_castle1_all_50_work_link_only_no_archive(self):
        self._register_link_only()
        for tool_no in range(1, 51):
            self.sent.clear()
            bot.castle_tool_start(CHAT, USER, tool_no)
            self._answer_castle1(tool_no)
            text = self._all_text()
            self.assertTrue(text.strip(), tool_no)
            for bad in FORBIDDEN:
                self.assertNotIn(bad, text, (tool_no, bad))
            self.assertNotIn("castle_await_archive",
                             str(bot.STATE.get(CHAT)), tool_no)

    def test_castle2_all_50_work_link_only_no_archive(self):
        self._register_link_only()
        for tool_no in range(1, 51):
            self.sent.clear()
            bot.castle2_run_tool(CHAT, USER, tool_no)
            self._answer_castle2(tool_no)
            text = self._all_text()
            self.assertTrue(text.strip(), tool_no)
            for bad in FORBIDDEN:
                self.assertNotIn(bad, text, (tool_no, bad))

    def test_castle2_engine_empty_summary_honest_cards(self):
        ctx = {"account": {"platform": "instagram",
                           "username": "haris.test"},
               "summary": None, "prev": None, "answers": {},
               "public": {"state": "unknown"}, "now": 1700000000}
        for tool in castle2.TOOLS:
            card = castle2.tool_result(tool["no"], ctx)["card"]
            self.assertGreater(len(card), 80, tool["no"])
            for bad in FORBIDDEN:
                self.assertNotIn(bad, card, (tool["no"], bad))
        deep = castle2.tool_result(28, ctx)["card"]
        self.assertIn("📏 مقاس", deep)

    def test_no_account_prompts_link_only_both_castles(self):
        bot.castle_tool_start(CHAT, USER, 4)
        self.assertIn("بالرابط فقط", self._all_text())
        self.sent.clear()
        bot.castle2_run_tool(CHAT, USER, 28)
        self.assertIn("بالرابط فقط", self._all_text())

    def test_home_texts_optional_archive_button(self):
        # v12.108: simple homes, no archive/register buttons when
        # registered; 100 = 50 + 50 stated in both castles.
        self._register_link_only()
        bot.castle_home(CHAT, USER)
        texts = [t for t, _cb in _buttons(self.sent[-1][2])]
        self.assertFalse(any("أرشيفي" in t for t in texts), texts)
        self.assertIn("50 من المئة", self._all_text())
        self.sent.clear()
        bot.castle2_home(CHAT, USER)
        texts = [t for t, _cb in _buttons(self.sent[-1][2])]
        self.assertFalse(any("أرشيفي" in t for t in texts), texts)
        self.assertIn("50 من المئة", self._all_text())

    def test_no_gate_text_in_source_path(self):
        src = open(os.path.join(ROOT, "bot.py"),
                   encoding="utf-8").read()
        for bad in ("يُفتح برفع أرشيفك", "تُفتح برفع أرشيفك",
                    "الأحمر ينتظر أرشيفك",
                    "الحساسة تُفتح بأرشيفك",
                    "ارفع أرشيفك مرة واحدة فيُفتح"):
            self.assertNotIn(bad, src, bad)


if __name__ == "__main__":
    unittest.main()
