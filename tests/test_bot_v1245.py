"""Tests for bot v12.45 — deadline forecast
(/forecast) + the /exposure fix plan.

Forecast: recorded RDAP/TLS/endoflife payloads with
a FIXED today (2026-01-15) so days-left arithmetic
is exact: domain expiry, per-host cert expiries
(main via probe, sub via light handshake), EOL
dates matched by cycle (major.minor, then major),
eol=false absent, eol=true dateless-ended, failed
sources named, and a no-dated-artifacts domain ->
honest «لا مواعيد معروفة».

Fix plan: a recorded findings set must come back
ordered by (severity desc, effort asc) per the
documented rule table, INFO excluded, originals
unaltered; and the /exposure card gains the
closing section with every effort labelled
«تقدير».
"""
import datetime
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

TODAY = datetime.date(2026, 1, 15)
DT = datetime.datetime

FETCHED = {
    "final_url": "https://cal.example/", "status": 200,
    "headers": {"x-powered-by": "PHP/7.4.3",
                "server": "nginx/1.18.0"},
    "cookies": "",
    "body": ('<meta name="generator" '
             'content="WordPress 6.4.2">'
             '<script src="/jquery-3.4.1.min.js">'
             "</script>"),
}

EOL = {
    "php": [{"cycle": "8.1", "eol": "2025-11-25"},
            {"cycle": "7.4", "eol": "2022-11-28"}],
    "nginx": [{"cycle": "1.18", "eol": "2021-04-20"}],
    "jquery": [{"cycle": "3", "eol": "2028-01-01"}],
    "wordpress": [{"cycle": "6.4", "eol": False}],
}


def deps(**over):
    base = {
        "rdap": lambda d: {"expires": "2026-07-01",
                           "created": "2020-01-01"},
        "crtsh_entries": lambda d: [
            {"name_value": "api.cal.example"}],
        "tls_probe": lambda h: {
            "cert": {"not_after": DT(2026, 3, 1)}},
        "cert_light": lambda h: {
            "not_after": DT(2025, 12, 20)},
        "tech_fetch": lambda url: dict(FETCHED),
        "eol_fetch": lambda p: EOL.get(p),
    }
    base.update(over)
    return base


class ForecastProductsTest(unittest.TestCase):
    def test_products_with_versions_only(self):
        pairs = dict(bot.forecast_products(FETCHED))
        self.assertEqual(pairs, {
            "php": "7.4.3", "nginx": "1.18.0",
            "jquery": "3.4.1", "wordpress": "6.4.2"})

    def test_cycle_matching(self):
        cycles = [{"cycle": "7", "eol": "2000-01-01"},
                  {"cycle": "7.4", "eol": "2022-11-28"}]
        self.assertEqual(
            bot._eol_match(cycles, "7.4.3")["eol"],
            "2022-11-28")  # major.minor wins over major
        self.assertEqual(
            bot._eol_match([{"cycle": "3", "eol": "x"}],
                           "3.4.1")["cycle"], "3")
        self.assertIsNone(bot._eol_match(cycles, "9.9.9"))


class ForecastCollectTest(unittest.TestCase):
    def collect(self, **over):
        return bot.forecast_collect("cal.example",
                                    deps=deps(**over),
                                    today=TODAY)

    def test_calendar_exact(self):
        res = self.collect()
        self.assertTrue(res["ok"])
        self.assertEqual(res["failed"], [])
        got = [(it["label"], str(it["date"]), it["days"],
                it["ended"]) for it in res["items"]]
        self.assertEqual(got, [
            ("نهاية دعم nginx 1.18.0 (دورة 1.18)",
             "2021-04-20",
             (datetime.date(2021, 4, 20) - TODAY).days,
             True),
            ("نهاية دعم php 7.4.3 (دورة 7.4)",
             "2022-11-28",
             (datetime.date(2022, 11, 28) - TODAY).days,
             True),
            ("انتهاء شهادة api.cal.example",
             "2025-12-20", -26, True),
            ("انتهاء شهادة cal.example",
             "2026-03-01", 45, False),
            ("انتهاء تسجيل النطاق cal.example",
             "2026-07-01", 167, False),
            ("نهاية دعم jquery 3.4.1 (دورة 3)",
             "2028-01-01",
             (datetime.date(2028, 1, 1) - TODAY).days,
             False),
        ])  # wordpress eol=false -> absent, as designed

    def test_failed_sources_named(self):
        res = self.collect(
            rdap=lambda d: None,
            cert_light=lambda h: None,
            eol_fetch=lambda p: None)
        names = " ".join(res["failed"])
        self.assertIn("RDAP", names)
        self.assertIn("شهادة api.cal.example", names)
        self.assertIn("endoflife.date (php)", names)
        labels = [it["label"] for it in res["items"]]
        self.assertFalse(any("php" in x for x in labels))
        self.assertFalse(any("api.cal" in x
                             for x in labels))

    def test_eol_true_is_dateless_ended_first(self):
        res = self.collect(eol_fetch=lambda p: [
            {"cycle": "7.4", "eol": True}]
            if p == "php" else EOL.get(p))
        first = res["items"][0]
        self.assertIsNone(first["date"])
        self.assertTrue(first["ended"])
        self.assertIn("انتهى الدعم (بلا تاريخ معلن)",
                      first["label"])

    def test_no_dated_artifacts(self):
        res = bot.forecast_collect(
            "cal.example",
            deps=deps(rdap=lambda d: {},
                      crtsh_entries=lambda d: [],
                      tls_probe=lambda h: {"cert": {}},
                      tech_fetch=lambda url: {
                          "headers": {}, "cookies": "",
                          "body": ""}),
            today=TODAY)
        self.assertEqual(res["items"], [])
        card = bot.forecast_card_lookup(
            "cal.example",
            deps=deps(rdap=lambda d: {},
                      crtsh_entries=lambda d: [],
                      tls_probe=lambda h: {"cert": {}},
                      tech_fetch=lambda url: {
                          "headers": {}, "cookies": "",
                          "body": ""}),
            today=TODAY)
        self.assertIn("لا مواعيد معروفة", card)

    def test_card_renders_calendar(self):
        card = bot.forecast_card_lookup(
            "cal.example", deps=deps(), today=TODAY)
        self.assertIn("🔮 مواعيد قادمة — cal.example", card)
        self.assertIn("بعد 45 يوماً", card)
        self.assertIn("انتهى منذ 26 يوماً", card)
        self.assertIn("ملاحظة الصدق", card)


def finding(sev, cat, title, host="h.example"):
    return {"severity": sev, "category": cat,
            "title": title, "host": host,
            "source": "قياس", "evidence": "دليل",
            "fix": "إصلاح"}


class FixPlanTest(unittest.TestCase):
    FINDINGS = [
        finding(bot._SEV_LOW, "headers", "low-headers"),
        finding(bot._SEV_HIGH, "zombie", "high-zombie"),
        finding(bot._SEV_HIGH, "secrets", "high-secrets"),
        finding(bot._SEV_MED, "headers", "med-headers"),
        finding(bot._SEV_HIGH, "headers", "high-headers"),
        finding(bot._SEV_INFO, "secrets", "info-secrets"),
        finding(bot._SEV_MED, "mystery", "med-mystery"),
        finding(bot._SEV_LOW, "twins", "low-twins"),
    ]

    def test_ordering_matches_rule_table(self):
        plan = bot.exposure_fix_plan(list(self.FINDINGS))
        got = [(r["title"], r["effort"]) for r in plan]
        self.assertEqual(got, [
            ("high-secrets", "فوري"),
            ("high-headers", "سريع"),
            ("high-zombie", "مشروع"),
            ("med-headers", "سريع"),
            ("med-mystery", "متوسط"),  # unknown -> default
            ("low-headers", "سريع"),
            ("low-twins", "مشروع"),
        ])  # INFO excluded entirely

    def test_originals_unaltered(self):
        src = [dict(f) for f in self.FINDINGS]
        bot.exposure_fix_plan(src)
        self.assertTrue(all("effort" not in f for f in src))

    def test_report_gains_closing_section(self):
        report_findings = [
            dict(f, category="email")
            if f["title"] == "med-mystery" else dict(f)
            for f in self.FINDINGS]
        data = {
            "domain": "cal.example",
            "hosts": ["cal.example"], "wildcard": False,
            "components": [], "elapsed": 1, "score": 80,
            "partial": False,
            "findings": report_findings,
            "infos": [], "host_ips": {},
            "reputation": [], "clean_hosts": [],
            "failed_components": [],
            "label_redactions": [],
        }
        with mock.patch.object(bot, "exposure_build",
                               return_value=data):
            card = bot.exposure_report("cal.example")
        self.assertIn("🧾 خطة الإصلاح المرتبة", card)
        self.assertIn("الجهد التقديري: فوري (تقدير)", card)
        plan_at = card.index("🧾 خطة الإصلاح المرتبة")
        self.assertLess(card.index("high-secrets",
                                   plan_at),
                        card.index("high-zombie", plan_at))
        # the findings themselves still render above it
        self.assertIn("high-zombie", card[:plan_at])


def _msg(text, chat=777002):
    return {"chat": {"id": chat}, "from": {"id": chat},
            "text": text}


class ForecastHandlerTest(unittest.TestCase):
    def setUp(self):
        bot.STATE.pop(777002, None)

    def tearDown(self):
        bot.STATE.pop(777002, None)

    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.103")

    def test_menu_button(self):
        flat = [b for row in bot.MAIN_KB["inline_keyboard"]
                for b in row]
        self.assertIn(("🔮 مواعيد قادمة", "forecast_card"),
                      [(b["text"], b["callback_data"])
                       for b in flat])

    def test_command_sets_state(self):
        with mock.patch.object(bot, "send") as send:
            bot.handle_message(_msg("/forecast"))
        self.assertEqual(bot.STATE[777002]["step"],
                         "forecast_await_domain")
        self.assertIn("مواعيد قادمة", send.call_args[0][1])

    def test_state_flow_builds_card(self):
        bot.STATE[777002] = {"step": "forecast_await_domain"}
        sent = []
        with mock.patch.object(bot, "send",
                               lambda *a, **k: None), \
                mock.patch.object(
                    bot, "send_long",
                    lambda cid, text, kb=None:
                    sent.append(text)), \
                mock.patch.object(bot, "_domain_rdap",
                                  deps()["rdap"]), \
                mock.patch.object(bot, "_crtsh_entries",
                                  deps()["crtsh_entries"]), \
                mock.patch.object(bot, "tls_probe",
                                  deps()["tls_probe"]), \
                mock.patch.object(bot, "_cert_light",
                                  deps()["cert_light"]), \
                mock.patch.object(bot, "_tech_fetch",
                                  deps()["tech_fetch"]), \
                mock.patch.object(bot, "_eol_fetch",
                                  deps()["eol_fetch"]):
            bot.handle_message(_msg("cal.example"))
        self.assertEqual(len(sent), 1)
        self.assertIn("مواعيد قادمة — cal.example", sent[0])
        self.assertIn("انتهاء تسجيل النطاق", sent[0])


if __name__ == "__main__":
    unittest.main()
