# -*- coding: utf-8 -*-
"""Tests for bot v12.112 — «🚨 رادار الثغرات» /vulnradar.

Real official sources (CISA KEV + public NVD), faked here:
today/week/hottest/categories, CVE search, 100 truncated
dangerous-command lesson, opt-in daily alert, kill switch.
Defensive detail only — no working exploit code.
"""
import os
import sys
import tempfile
import unittest
from datetime import date, datetime, timezone, timedelta
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
os.environ.setdefault("ENGINE_API_TOKEN", "test")
os.environ.setdefault("SCAN_APPROVAL_SECRET", "s" * 40)
_fd, _DB = tempfile.mkstemp(suffix=".sqlite3")
os.close(_fd)
os.environ["BOT_DB_PATH"] = _DB
os.environ.pop("DATABASE_URL", None)
os.environ.pop("VULN_RADAR_ENABLED", None)

import bot  # noqa: E402
import vuln_radar as vr  # noqa: E402

CHAT = 777112
USER = 555312
ROOT = os.path.join(os.path.dirname(__file__), "..")
TODAY = date(2026, 12, 17)

ENTRIES = [
    {"cveID": "CVE-2026-151754",
     "vendorProject": "Barracuda Networks",
     "product": "Email Security Gateway (ESG)",
     "vulnerabilityName": "OS Command Injection",
     "dateAdded": "2026-12-17",
     "shortDescription": "unauthenticated command injection",
     "requiredAction": "Apply vendor mitigations.",
     "dueDate": "2026-12-20",
     "knownRansomwareCampaignUse": "Unknown",
     "notes": "https://example.com/advisory",
     "cwes": ["CWE-78", "CWE-306"]},
    {"cveID": "CVE-2026-120017",
     "vendorProject": "SAP", "product": "NetWeaver",
     "vulnerabilityName": "SAML Authentication Bypass",
     "dateAdded": "2026-12-16",
     "shortDescription": "forge a login response",
     "requiredAction": "Apply SAP note.",
     "dueDate": "2026-12-19",
     "knownRansomwareCampaignUse": "Known",
     "notes": "", "cwes": ["CWE-347"]},
    {"cveID": "CVE-2026-111111",
     "vendorProject": "Google", "product": "Chrome",
     "vulnerabilityName": "Chrome Sandbox Escape",
     "dateAdded": "2026-11-01",
     "shortDescription": "browser escape",
     "requiredAction": "Update Chrome.",
     "dueDate": "2026-12-01",
     "knownRansomwareCampaignUse": "Unknown",
     "notes": "", "cwes": ["CWE-122"]},
    {"cveID": "CVE-2026-222222",
     "vendorProject": "Meta", "product": "Instagram",
     "vulnerabilityName": "Instagram Session Issue",
     "dateAdded": "2026-12-15",
     "shortDescription": "session handling flaw",
     "requiredAction": "Update the app.",
     "dueDate": "2027-01-15",
     "knownRansomwareCampaignUse": "Unknown",
     "notes": "", "cwes": ["CWE-384"]},
]
KEV = {"ok": True, "status": 200, "entries": ENTRIES,
       "count": 1852, "released": "2026-12-17T17:42:53Z",
       "fetched_at": "2026-12-17 22:06"}
NVD_OK = {"ok": True, "status": 200, "cvss": 9.2,
          "severity": "CRITICAL",
          "description": "builds before 9.4.0.033 allow "
                         "command execution",
          "affected": [], "references": []}


class RadarModule(unittest.TestCase):
    def test_categories(self):
        self.assertEqual(vr.categorize(ENTRIES[2]), "browsers")
        self.assertEqual(vr.categorize(ENTRIES[3]), "social")
        self.assertEqual(vr.categorize(ENTRIES[1]), "servers")

    def test_today_week_hot(self):
        rows, total = vr.filter_entries(
            ENTRIES, "today", today=TODAY)
        self.assertEqual((total, rows[0]["cveID"]),
                         (1, "CVE-2026-151754"))
        _rows, total = vr.filter_entries(
            ENTRIES, "week", today=TODAY)
        self.assertEqual(total, 3)
        rows, _ = vr.filter_entries(
            ENTRIES, "hot", today=TODAY)
        self.assertEqual(rows[0]["cveID"], "CVE-2026-120017")
        self.assertGreater(vr.hot_score(ENTRIES[1], TODAY),
                           vr.hot_score(ENTRIES[0], TODAY))

    def test_detail_card_defensive_complete(self):
        card = vr.detail_card(ENTRIES[0], NVD_OK, today=TODAY)
        for needle in ("📏 مقاس", "الآلية", "المتأثر",
                       "قبل 9.4.0.033", "الاستغلال الفعلي",
                       "علامات استهداف", "التصحيح والإغلاق",
                       "CVSS 9.2", "CISA KEV + NVD",
                       "ممنوع الاستغلال"):
            self.assertIn(needle, card)

    def test_detail_card_nvd_silent_declared(self):
        card = vr.detail_card(
            ENTRIES[0],
            {"ok": False, "error": "TimeoutError"},
            today=TODAY)
        self.assertIn("NVD لم يجب", card)
        self.assertIn("لا أختلقها", card)

    def test_lesson_100_truncated(self):
        cards = vr.lesson_cards()
        self.assertEqual(len(cards), 10)
        joined = "\n".join(cards)
        for n in (1, 50, 100):
            self.assertIn(f"{n}. ", joined)
        self.assertIn("site.example", joined)
        self.assertIn("ممنوع الاستغلال", joined)

    def test_kev_silent_declared(self):
        vr._KEV_CACHE["result"] = None
        vr._KEV_CACHE["at"] = 0.0

        def boom(url):
            raise TimeoutError("slow")
        result = vr.fetch_kev(fetcher=boom, now=999999.0)
        self.assertFalse(result["ok"])
        self.assertIn("لم يجب", vr.home_card(result))
        vr._KEV_CACHE["result"] = None
        vr._KEV_CACHE["at"] = 0.0

    def test_parse_cve(self):
        self.assertEqual(
            vr.parse_cve("ابحث cve-2026-151754 من فضلك"),
            "CVE-2026-151754")
        self.assertIsNone(vr.parse_cve("لا رقم هنا"))


class RadarGlue(unittest.TestCase):
    def setUp(self):
        self.sent = []
        bot.STATE.pop(CHAT, None)
        with bot.db() as conn:
            conn.execute("DELETE FROM vuln_radar_subs "
                         "WHERE user_id=?", (USER,))

    def _send(self, chat_id, text, reply_markup=None):
        self.sent.append(text)

    def test_version_catalog_menu_docker(self):
        self.assertEqual(bot.BOT_VERSION, "v12.112")
        self.assertIn("(109) رادار الثغرات", bot.CATALOG_NOTE)
        self.assertIn("vuln_radar_card", str(bot.MAIN_KB))
        with open(os.path.join(ROOT, "Dockerfile")) as fh:
            self.assertIn("vuln_radar.py", fh.read())

    def test_home_and_lists_and_detail(self):
        with mock.patch.object(bot, "send", self._send), \
                mock.patch.object(bot, "send_long", self._send), \
                mock.patch.object(bot._vr, "fetch_kev",
                                  return_value=KEV), \
                mock.patch.object(bot._vr, "nvd_lookup",
                                  return_value=NVD_OK):
            bot.vuln_radar_home(CHAT, USER)
            self.assertIn("1852", self.sent[-1])
            bot.vuln_radar_callback(CHAT, USER, "vr:today")
            self.assertIn("CVE-2026-151754", self.sent[-1])
            bot.vuln_radar_callback(
                CHAT, USER, "vr:cve:CVE-2026-151754")
            self.assertIn("التصحيح والإغلاق", self.sent[-1])
            bot.vuln_radar_callback(CHAT, USER, "vr:cat:social")
            self.assertIn("CVE-2026-222222", self.sent[-1])

    def test_search_state_and_command(self):
        with mock.patch.object(bot, "send", self._send), \
                mock.patch.object(bot, "send_long", self._send), \
                mock.patch.object(bot._vr, "fetch_kev",
                                  return_value=KEV), \
                mock.patch.object(bot._vr, "nvd_lookup",
                                  return_value=NVD_OK):
            bot.vuln_radar_callback(CHAT, USER, "vr:search")
            self.assertEqual(bot.STATE[CHAT]["step"],
                             "vr_await_cve")
            bot.handle_message({
                "chat": {"id": CHAT}, "from": {"id": USER},
                "text": "CVE-2026-120017"})
            self.assertIn("CVE-2026-120017", self.sent[-1])
            bot.handle_message({
                "chat": {"id": CHAT}, "from": {"id": USER},
                "text": "/vulnradar"})
            self.assertIn("رادار الثغرات", self.sent[-1])

    def test_subscribe_unsubscribe_daily(self):
        with mock.patch.object(bot, "send", self._send), \
                mock.patch.object(bot._vr, "fetch_kev",
                                  return_value=KEV):
            bot.vuln_radar_callback(CHAT, USER, "vr:sub")
            self.assertTrue(bot._vr_sub_state(USER))
            fake_now = datetime(2026, 12, 17, 9, 0,
                                tzinfo=timezone(
                                    timedelta(hours=3)))

            class FakeDT(datetime):
                @classmethod
                def now(cls, tz=None):
                    return fake_now
            with mock.patch.object(bot._vr, "datetime",
                                   FakeDT):
                bot._vr_daily_run()
            self.assertIn("تنبيه رادار الثغرات اليومي",
                          self.sent[-1])
            count = len(self.sent)
            with mock.patch.object(bot._vr, "datetime",
                                   FakeDT):
                bot._vr_daily_run()  # same day: no repeat
            self.assertEqual(len(self.sent), count)
            bot.vuln_radar_callback(CHAT, USER, "vr:unsub")
            self.assertFalse(bot._vr_sub_state(USER))

    def test_kill_switch(self):
        with mock.patch.object(bot, "send", self._send), \
                mock.patch.dict(os.environ,
                                {"VULN_RADAR_ENABLED": "0"}):
            bot.vuln_radar_home(CHAT, USER)
            self.assertIn("موقوف", self.sent[-1])


if __name__ == "__main__":
    unittest.main()
