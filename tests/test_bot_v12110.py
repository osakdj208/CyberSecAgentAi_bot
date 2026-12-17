# -*- coding: utf-8 -*-
"""Tests for bot v12.111 — stronger investigator evidence file.

PDF+CSV+JSON bundle with numbered hashed evidence rows and an
Aden seal, two-link owner comparison, a multi-account queue
(one case + one official report per account, never mass
reporting), case re-measure reminders, and a measured line on
every card. No network: public measurement/send are faked.
"""
import csv
import io
import json
import os
import sys
import tempfile
import time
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
import investigator as inv  # noqa: E402

CHAT = 777110
USER = 555310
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
REF_PUBLIC = {
    "name": "Official Support",
    "bio": "اربح هدية مجانية تواصل واتساب للربح",
    "captions": ["اربح جائزة كبيرة اليوم معنا الآن فورًا"],
    "profile": {"counts": {"متابِعون": 9000, "يتابع": 10}},
}


def _findings():
    target = inv.parse_target(
        "https://www.instagram.com/official.support")
    reference = {"platform": "instagram",
                 "username": "official_support"}
    return inv.analyze(target, public=RICH,
                       reference=reference,
                       reference_public=REF_PUBLIC), reference


class InvestigatorEvidence(unittest.TestCase):
    def test_version_catalog(self):
        self.assertEqual(bot.BOT_VERSION, "v12.111")
        self.assertIn("(107) محقق المخالفات", bot.CATALOG_NOTE)
        self.assertIn("PDF+CSV+JSON", bot.CATALOG_NOTE)
        self.assertIn("ختم عدن", bot.CATALOG_NOTE)
        self.assertIn("لا يبلّغ آليًا ولا جماعيًا", bot.CATALOG_NOTE)
        docker = open(os.path.join(ROOT, "Dockerfile"),
                      encoding="utf-8").read()
        self.assertIn("investigator.py", docker)

    def test_every_card_measured_line_and_source(self):
        findings, reference = _findings()
        for tool_no in range(1, 11):
            result = inv.tool_card(tool_no, {
                "findings": findings, "reference": reference,
                "cases": [], "when": inv.aden_now_str(),
                "now_ts": time.time()})
            self.assertIn("📏 مقاس", result["card"], tool_no)
            self.assertIn("المصدر:", result["card"], tool_no)
            for filler in ("لم تُجب", "أجب بالأزرار",
                           "تعميق اختياري"):
                self.assertNotIn(filler, result["card"])

    def test_bundle_files_rows_and_hashes(self):
        findings, reference = _findings()
        docs = inv.evidence_bundle(findings, reference)
        self.assertEqual([d[0] for d in docs],
                         ["violation-evidence.pdf",
                          "violation-evidence.csv",
                          "violation-evidence.json"])
        self.assertTrue(docs[0][1].startswith(b"%PDF"))
        rows = list(csv.DictReader(io.StringIO(
            docs[1][1].decode("utf-8-sig"))))
        self.assertGreaterEqual(len(rows), 10)
        self.assertTrue(all(len(r["sha256"]) == 64
                            for r in rows))
        payload = json.loads(docs[2][1].decode("utf-8"))
        self.assertEqual(payload["version"], "v12.111")
        self.assertIn("عدن", payload["sealed_aden"])
        self.assertEqual(len(payload["evidence_rows"]),
                         len(rows))
        lines = "\n".join(inv._evidence_lines(
            findings, reference))
        for needle in ("ملخص القضية", "جدول الأدلة المقاسة",
                       "روابط الإبلاغ الرسمية",
                       "نص الإبلاغ الجاهز", "بتوقيت عدن",
                       "مقارنة المخالف بحساب صاحب القضية"):
            self.assertIn(needle, lines)

    def test_two_link_comparison_measured(self):
        findings, _reference = _findings()
        comp = findings["comparison"]
        self.assertIsNotNone(comp)
        self.assertGreater(comp["match_score"], 0)
        self.assertIn("تشابه اسم المستخدم",
                      "\n".join(comp["lines"]))
        card = inv.tool_card(1, {"findings": findings})["card"]
        self.assertIn("مقارنة رابطين", card)
        self.assertIn("درجة التطابق", card)

    def test_parse_targets_queue_dedup_cap(self):
        targets = inv.parse_targets(
            "https://www.instagram.com/a1 "
            "https://www.instagram.com/b2 "
            "https://www.instagram.com/a1 "
            "https://www.facebook.com/c3 "
            "https://www.instagram.com/d4 "
            "https://www.instagram.com/e5 "
            "https://www.instagram.com/f6")
        self.assertEqual([t["username"] for t in targets],
                         ["a1", "b2", "c3", "d4", "e5"])

    def test_case_reminder_remeasure_due(self):
        now = 100 * 86400.0
        due = inv.case_reminder(
            {"status": "submitted",
             "updated_ts": now - 8 * 86400}, now_ts=now)
        self.assertTrue(due["remeasure_due"])
        self.assertEqual(due["age_days"], 8)
        fresh = inv.case_reminder(
            {"status": "submitted",
             "updated_ts": now - 86400}, now_ts=now)
        self.assertFalse(fresh["remeasure_due"])

    def test_blocked_zero_still_bundle_no_report_text(self):
        target = inv.parse_target(
            "https://www.instagram.com/nasa")
        findings = inv.analyze(target, public={
            "state": "blocked", "http_status": 400,
            "source": "حجب موثق"})
        ar, en = inv.report_texts(findings)
        self.assertIsNone(ar)
        self.assertIsNone(en)
        docs = inv.evidence_bundle(findings)
        self.assertEqual(len(docs), 3)
        card = inv.tool_card(7, {"findings": findings})["card"]
        self.assertIn("📏 مقاس", card)
        self.assertIn("HTTP 400", card)


class InvestigatorWiring(unittest.TestCase):
    def setUp(self):
        self.sent = []
        self.docs = []
        bot._INV_SESSIONS.clear()
        bot.STATE.pop(CHAT, None)
        with bot.db() as conn:
            conn.execute("DELETE FROM inv_cases "
                         "WHERE user_id=?", (USER,))

    def _capture(self):
        def send(chat_id, text, reply_markup=None):
            self.sent.append(text)

        def send_long(chat_id, text, reply_markup=None):
            self.sent.append(text)

        def send_document(chat_id, filename, data,
                          caption=None):
            self.docs.append((filename, data))
        return (mock.patch.object(bot, "send", send),
                mock.patch.object(bot, "send_long", send_long),
                mock.patch.object(bot, "send_document",
                                  send_document))

    def _run_message(self, text):
        patches = self._capture()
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

    def test_two_links_ten_cards_three_files(self):
        self._run_message(
            "https://www.instagram.com/official.support "
            "https://www.instagram.com/official_support")
        joined = "\n".join(self.sent)
        self.assertIn("مقارنة الرابطين", joined)
        self.assertIn("حزمة أدلة PDF+CSV+JSON", joined)
        self.assertEqual([d[0] for d in self.docs],
                         ["violation-evidence.pdf",
                          "violation-evidence.csv",
                          "violation-evidence.json"])

    def test_queue_three_accounts_three_cases(self):
        self._run_message(
            "https://www.instagram.com/aaa1 "
            "https://www.instagram.com/bbb2 "
            "https://www.instagram.com/ccc3")
        cases = bot._inv_cases(USER, 10)
        self.assertEqual(len(cases), 3)
        self.assertTrue(all(c["status"] == "prepared"
                            for c in cases))
        joined = "\n".join(self.sent)
        self.assertIn("قائمة مخالفين: 3 حسابات", joined)
        self.assertIn("لا بلاغ آلي ولا جماعي", joined)
        # one evidence bundle per account
        self.assertEqual(len(self.docs), 9)

    def test_remeasure_updates_score_keeps_status(self):
        self._run_message(
            "https://www.instagram.com/official.support "
            "https://www.instagram.com/official_support")
        patches = self._capture()
        for patch in patches:
            patch.start()
        try:
            bot.investigator_callback(
                CHAT, USER, "inv:case_new")
            case = bot._inv_cases(USER, 1)[0]
            with mock.patch.object(
                    bot, "_inv_public",
                    return_value={"state": "blocked",
                                  "http_status": 400,
                                  "source": "حجب"}), \
                    mock.patch.object(
                        bot, "castle_accounts",
                        return_value=[]), \
                    mock.patch.object(
                        bot, "link_collect",
                        return_value={"ok": False}):
                bot.investigator_callback(
                    CHAT, USER,
                    f"inv:remeasure:{case['id']}")
        finally:
            for patch in patches:
                patch.stop()
        updated = bot._inv_cases(USER, 1)[0]
        self.assertEqual(updated["status"], "prepared")
        self.assertIn("إعادة قياس قضية",
                      "\n".join(self.sent))


if __name__ == "__main__":
    unittest.main()
