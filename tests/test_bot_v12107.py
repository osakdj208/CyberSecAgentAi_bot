"""Tests for bot v12.107 — «🕵️ محقق المخالفات» /investigate.

Ten link-only tools over a public IG/FB account: impersonation,
scam (bio phrases + /link verdicts), spam/fake patterns, stolen
content, harassment, declared severity + Meta category, evidence
PDF + SHA256, Arabic/English report text, official routes, case
tracker. Honesty: no auto-reporting, no report text when no
signals measured, blocked measurement declared. No real platform
touched (social_identity/link_collect mocked).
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

import bot  # noqa: E402
import investigator as inv  # noqa: E402

CHAT = 777107
USER = 555307
ROOT = os.path.join(os.path.dirname(__file__), "..")

SCAM_PUBLIC = {
    "state": "found", "name": "Haris Official",
    "bio": "اربح هدية مجانية! حوّل مبلغ رسوم الشحن "
           "https://bit.ly/win-prize-now",
    "texts": [], "captions": ["giveaway free iphone claim "
                               "your prize"]}
REF_PUBLIC = {
    "state": "found", "name": "Haris Official",
    "bio": "مدرب أمن سيبراني — تعليم الطلاب الدفاع الرقمي",
    "texts": [], "captions": ["درس اليوم عن حماية حسابك من "
                               "التصيد والروابط المشبوهة خطوة "
                               "بخطوة للمبتدئين"]}
CLEAN_PUBLIC = {
    "state": "found", "name": "طالب مجتهد",
    "bio": "أتعلم الأمن السيبراني وأشارك ملخصات الدروس",
    "texts": [], "captions": ["ملخص درس اليوم عن كلمات "
                               "المرور القوية والتحقق بخطوتين"]}


def _buttons(kb):
    out = []
    for row in (kb or {}).get("inline_keyboard", []) \
            if isinstance(kb, dict) else []:
        for b in row:
            out.append((b.get("text", ""),
                        b.get("callback_data", "")))
    return out


class InvestigatorEngine(unittest.TestCase):
    def _findings(self, public=SCAM_PUBLIC, username="haris.0fficial",
                  link_results=None):
        return inv.analyze(
            {"platform": "instagram", "username": username,
             "url": f"https://www.instagram.com/{username}"},
            public=public,
            reference={"platform": "instagram",
                       "username": "haris.official"},
            reference_public=REF_PUBLIC,
            link_results=link_results if link_results is not None else [{
                "url": "https://bit.ly/win-prize-now",
                "verdict": "danger", "final_host": "evil.example",
                "flags": [{"level": "high",
                           "text": "نطاق حديث جداً"}]}])

    def test_parse_target_link_and_name(self):
        t = inv.parse_target(
            "https://www.instagram.com/Haris.Fake/")
        self.assertEqual(t["username"], "haris.fake")
        t = inv.parse_target("@some.page",
                             platform_hint="facebook")
        self.assertEqual(t["platform"], "facebook")
        self.assertIsNone(inv.parse_target(
            "https://example.com/x"))
        self.assertIsNone(inv.parse_target("@x"))  # no hint

    def test_impersonation_detector_planted(self):
        f = self._findings()
        det = f["detectors"]["impersonation"]
        self.assertGreaterEqual(det["score"], 45)
        self.assertTrue(det["signals"])

    def test_scam_detector_phrases_and_link(self):
        f = self._findings()
        det = f["detectors"]["scam"]
        self.assertGreaterEqual(det["score"], 60)
        joined = " ".join(det["signals"])
        self.assertIn("evil.example", joined)

    def test_spam_detector_patterns(self):
        f = inv.analyze(
            {"platform": "instagram",
             "username": "free.giveaway123456",
             "url": "https://www.instagram.com/x"},
            public={"state": "found", "name": "", "bio": "",
                    "texts": [], "captions": []})
        self.assertGreaterEqual(
            f["detectors"]["spam"]["score"], 50)

    def test_stolen_content_detector(self):
        public = dict(CLEAN_PUBLIC)
        public["captions"] = list(REF_PUBLIC["captions"])
        f = self._findings(public=public, username="copycat99",
                           link_results=[])
        self.assertGreaterEqual(
            f["detectors"]["copyright"]["score"], 55)

    def test_harassment_detector(self):
        public = dict(CLEAN_PUBLIC)
        public["bio"] = "سأفضحك وأنشر صورك يا حقير"
        f = self._findings(public=public, username="bully99",
                           link_results=[])
        self.assertGreaterEqual(
            f["detectors"]["harassment"]["score"], 50)

    def test_severity_table_and_category(self):
        f = self._findings()
        sev = f["severity"]
        self.assertGreater(sev["score"], 0)
        self.assertLessEqual(sev["score"], 100)
        self.assertIn(sev["category"],
                      ("impersonation", "scam"))
        self.assertEqual(
            sum(r["earned"] for r in sev["table"]),
            sev["score"])
        card = inv.tool_card(6, {"findings": f})["card"]
        self.assertIn("جدول معلن", card)

    def test_clean_account_honest_no_report_text(self):
        f = self._findings(public=CLEAN_PUBLIC,
                           username="good.student",
                           link_results=[])
        self.assertEqual(f["severity"]["category"], "none")
        ar, en = inv.report_texts(f)
        self.assertIsNone(ar)
        self.assertIsNone(en)
        card = inv.tool_card(8, {"findings": f})["card"]
        self.assertIn("لن أكتب نص بلاغ مضللًا", card)
        card6 = inv.tool_card(6, {"findings": f})["card"]
        self.assertIn("لا إشارات مخالفة مقاسة", card6)

    def test_blocked_measurement_declared(self):
        f = inv.analyze(
            {"platform": "instagram", "username": "someone",
             "url": "https://www.instagram.com/someone"},
            public={"state": "unknown", "name": "", "bio": "",
                    "texts": [], "captions": []})
        self.assertFalse(f["measured"])
        card = inv.tool_card(2, {"findings": f})["card"]
        self.assertIn("محجوب", card)

    def test_report_texts_ar_en(self):
        f = self._findings()
        ar, en = inv.report_texts(
            f, reference={"platform": "instagram",
                          "username": "haris.official"})
        self.assertIn("haris.0fficial", ar)
        self.assertIn("haris.official", ar)
        self.assertIn("Reported account", en)
        self.assertIn("Meta", en)

    def test_evidence_fingerprint_and_pdf(self):
        f = self._findings()
        fp = inv.evidence_fingerprint(f, "2026-12-16")
        self.assertEqual(len(fp), 64)
        self.assertEqual(
            fp, inv.evidence_fingerprint(f, "2026-12-16"))
        result = inv.tool_card(
            7, {"findings": f, "when": "2026-12-16"})
        self.assertIn(fp[:16],
                      inv.evidence_fingerprint(f, "2026-12-16"))
        self.assertIn("SHA256", result["card"])
        if "document" in result:
            self.assertTrue(
                result["document"][1].startswith(b"%PDF"))

    def test_official_routes(self):
        routes = inv.official_routes("instagram",
                                     "impersonation")
        urls = [r["url"] for r in routes["routes"]]
        self.assertTrue(any("help.instagram.com" in u
                            for u in urls))
        self.assertGreaterEqual(len(routes["steps"]), 4)
        routes = inv.official_routes("facebook", "copyright")
        urls = [r["url"] for r in routes["routes"]]
        self.assertTrue(any("facebook.com/help" in u
                            for u in urls))

    def test_all_ten_tools_cards(self):
        f = self._findings()
        for tool in inv.TOOLS:
            card = inv.tool_card(
                tool["no"],
                {"findings": f, "cases": [],
                 "reference": {"platform": "instagram",
                               "username": "haris.official"}}
            )["card"]
            self.assertGreater(len(card), 80, tool["no"])
            self.assertIn("لا يبلّغ آليًا", card, tool["no"])
            for bad in ("ارفع أرشيفك أولًا", "رمز مؤقت في البايو"):
                self.assertNotIn(bad, card, tool["no"])


class InvestigatorBotGlue(unittest.TestCase):
    def setUp(self):
        self.sent = []
        self.docs = []
        bot.STATE.pop(CHAT, None)
        bot._INV_SESSIONS.pop(USER, None)
        with bot.db() as conn:
            for table in ("castle_accounts", "inv_cases"):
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
                lambda parsed, **k: {
                    "state": "found",
                    "name": SCAM_PUBLIC["name"],
                    "texts": [],
                    "profile": {"bio": SCAM_PUBLIC["bio"],
                                "captions":
                                SCAM_PUBLIC["captions"]}}),
            mock.patch.object(
                bot, "link_collect",
                lambda link, **k: {
                    "ok": True, "verdict": "danger",
                    "final_host": "evil.example",
                    "flags": [{"level": "high",
                               "text": "نطاق حديث جداً"}]}),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def _all_text(self):
        return "\n".join(t for _c, t, _k in self.sent)

    def test_version_catalog_menu_docker(self):
        self.assertEqual(bot.BOT_VERSION, "v12.107")
        self.assertIn("(107) محقق المخالفات", bot.CATALOG_NOTE)
        self.assertIn("لا يبلّغ آليًا", bot.CATALOG_NOTE)
        labels = [t for t, _cb in _buttons(bot.MAIN_KB)]
        self.assertIn("🕵️ محقق المخالفات", labels)
        docker = open(os.path.join(ROOT, "Dockerfile"),
                      encoding="utf-8").read()
        self.assertIn("investigator.py", docker)

    def test_home_and_link_flow_all_tools(self):
        bot.castle_register_account(
            USER, "instagram", "haris.official",
            "self_declared_link")
        bot.investigator_home(CHAT, USER)
        self.assertIn("محقق المخالفات", self._all_text())
        bot.investigator_callback(CHAT, USER, "inv:check")
        bot.investigator_message_step(
            {}, CHAT, USER, bot.STATE[CHAT],
            "https://www.instagram.com/haris.0fficial")
        self.assertIn("درجة خطورة المخالفة", self._all_text())
        for tool_no in range(1, 11):
            self.sent.clear()
            bot.investigator_run_tool(CHAT, USER, tool_no)
            self.assertTrue(self._all_text().strip(), tool_no)

    def test_tool_without_target_prompts_link_only(self):
        bot.investigator_run_tool(CHAT, USER, 6)
        self.assertIn("بالرابط فقط", self._all_text())

    def test_case_lifecycle_masked_and_status(self):
        bot.investigator_callback(CHAT, USER, "inv:check")
        bot.investigator_message_step(
            {}, CHAT, USER, bot.STATE[CHAT],
            "@haris.0fficial")
        # bare @name asks platform first
        self.assertIn("على أي منصة", self._all_text())
        bot.investigator_callback(
            CHAT, USER, "inv:plat:instagram")
        bot.investigator_callback(CHAT, USER, "inv:case_new")
        cases = bot._inv_cases(USER)
        self.assertEqual(len(cases), 1)
        case = cases[0]
        self.assertEqual(case["status"], "prepared")
        self.assertNotIn("haris.0fficial",
                         case["target_username"])
        self.assertIn("…", case["target_username"])
        bot.investigator_callback(
            CHAT, USER,
            f"inv:status:{case['id']}:submitted")
        self.assertEqual(bot._inv_cases(USER)[0]["status"],
                         "submitted")
        bot.investigator_callback(
            CHAT, USER,
            f"inv:status:{case['id']}:rejected")
        self.sent.clear()
        bot.investigator_run_tool(CHAT, USER, 10)
        self.assertIn("اعتراض", self._all_text())

    def test_kill_switch(self):
        with mock.patch.dict(os.environ,
                             {"INVESTIGATOR_ENABLED": "0"}):
            bot.investigator_home(CHAT, USER)
        self.assertIn("موقوف", self._all_text())


if __name__ == "__main__":
    unittest.main()


class FullScanLinkOnly(unittest.TestCase):
    """v12.107 urgent fix: one link -> fifty complete results,
    no questions; link/file accepted in ANY castle state."""

    def setUp(self):
        self.sent = []
        self.docs = []
        bot.STATE.pop(CHAT, None)
        bot._INV_SESSIONS.pop(USER, None)
        bot._CASTLE_FACTS.pop(USER, None)
        with bot.db() as conn:
            for table in ("castle_accounts", "inv_cases",
                          "castle2_summaries",
                          "castle2_answers"):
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
            mock.patch.object(
                bot, "_castle_brand_measurer",
                lambda platform, username: "unknown"),
            mock.patch.object(
                bot, "link_collect",
                lambda link, **k: {"ok": True,
                                   "verdict": "ok",
                                   "final_host": "x.example",
                                   "flags": []}),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

    def _all_text(self):
        return "\n".join(t for _c, t, _k in self.sent)

    def _no_questions(self):
        for _c, _t, kb in self.sent:
            for _label, cb in _buttons(kb):
                self.assertNotIn(":ans:", cb)

    def test_castle2_full_scan_link_only_50_no_questions(self):
        bot.castle2_callback(CHAT, USER, "castle2:full")
        self.assertEqual(bot.STATE[CHAT]["step"],
                         "castle2_full_await_link")
        bot.castle2_message_step(
            {}, CHAT, USER, bot.STATE[CHAT],
            "https://www.instagram.com/haris.test")
        text = self._all_text()
        self.assertIn("اكتمل الفحص الشامل: 50/50", text)
        self.assertGreaterEqual(len(self.sent), 52)
        self._no_questions()
        self.assertNotIn("أرسل ملف الأرشيف كمستند ZIP", text)

    def test_castle1_full_scan_50_no_questions(self):
        bot.castle_register_account(
            USER, "instagram", "haris.test",
            "self_declared_link")
        bot.castle_callback(CHAT, USER, "castle:full")
        text = self._all_text()
        self.assertIn("اكتمل الفحص الشامل: 50/50", text)
        self.assertGreaterEqual(len(self.sent), 52)
        self._no_questions()

    def test_link_inside_archive_state_accepted(self):
        # the exact live-screenshot trap
        bot.STATE[CHAT] = {"step": "castle2_await_archive",
                           "tool": 0}
        msg = {"chat": {"id": CHAT}, "from": {"id": USER},
               "text": "https://www.instagram.com/haris.test"}
        bot.handle_message(msg)
        text = self._all_text()
        self.assertNotIn("أرسل ملف الأرشيف كمستند ZIP", text)
        self.assertIn("قُبل رابطك", text)
        self.assertIn("اكتمل الفحص الشامل: 50/50", text)

    def test_individual_tools_no_mandatory_questions(self):
        bot.castle_register_account(
            USER, "instagram", "haris.test",
            "self_declared_link")
        for tool_no in (13, 41):
            self.sent.clear()
            bot.castle_tool_start(CHAT, USER, tool_no)
            self.assertTrue(self._all_text().strip())
            self._no_questions()
        for tool_no in (7, 13, 36):
            self.sent.clear()
            bot.castle2_run_tool(CHAT, USER, tool_no)
            self.assertTrue(self._all_text().strip())
            self._no_questions()

    def test_file_in_any_state_accepted(self):
        bot.castle_register_account(
            USER, "instagram", "haris.test",
            "self_declared_link")
        bot.STATE[CHAT] = {"step": "castle2_await_username",
                           "platform": "instagram"}
        msg = {"chat": {"id": CHAT}, "from": {"id": USER},
               "photo": [{"file_id": "ph1", "file_size": 10}]}
        with mock.patch.object(
                bot, "download_app_bytes",
                lambda fid: b"\xff\xd8\xff\xe0" + b"x" * 100):
            bot.handle_message(msg)
        self.assertIn("قُبلت صورتك", self._all_text())

    def test_investigator_one_link_ten_sequential(self):
        bot.investigator_callback(CHAT, USER, "inv:check")
        bot.investigator_message_step(
            {}, CHAT, USER, bot.STATE[CHAT],
            "https://www.instagram.com/haris.0fficial")
        text = self._all_text()
        self.assertIn("النتائج الكاملة للعشر", text)
        for tool_no in range(1, 11):
            self.assertIn(f"{tool_no}.", text, tool_no)
        self._no_questions()

    def test_no_invented_results_when_blocked(self):
        bot.castle_register_account(
            USER, "instagram", "haris.test",
            "self_declared_link")
        bot.castle2_full_scan(CHAT, USER)
        text = self._all_text()
        self.assertIn("لا يظهر من رابط", text)
