"""Tests for bot v12.69 — «معدّاد النطاقات
الفرعية السلبي» (/subs), stage T1 of the
students' 100-tool table queue.

Passive sources only, MEASURED before wiring
(2026-12-07): crt.sh (existing machinery),
CertSpotter and HackerTarget answered; RapidDNS
answers but its page is a DNS-record history,
not a census (not wired); the Wayback CDX host
index did not answer within 60s (not wired).

The merge fixture carries INDEPENDENTLY
hand-computed expectations (see fixture_proof.py
in scratch/v1269 — the same numbers):

crt.sh stub entries -> {www: 2023-04-01,
  api: 2023-04-01, root: 2021-05-01}, returned 3
CertSpotter stub -> {www 2023-03-15, mail
  2020-07-04, root, + 2 rejected}, returned 3
HackerTarget stub -> {www, dev, root (+dup)},
  returned 3
Merged census: www (3 sources, first seen
  2023-03-15), api (crtsh only), mail
  (certspotter only), dev (hackertarget only)
  = 4 unique names; unique contribution 1/1/1;
  root returned by all three sources.
"""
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

USER = 669001
CHAT = 777669

CRT_ENTRIES = [
    {"name_value": "www.example.com\napi.example.com",
     "common_name": "www.example.com",
     "entry_timestamp": "2023-05-01T00:00:00",
     "not_before": "2023-04-01T00:00:00"},
    {"name_value": "*.example.com",
     "entry_timestamp": "2022-01-15T00:00:00",
     "not_before": "2022-01-10T00:00:00"},
    {"name_value": "API.example.com.",
     "entry_timestamp": "2024-02-02T00:00:00",
     "not_before": "2024-02-02T00:00:00"},
    {"name_value": "example.com",
     "entry_timestamp": "2021-06-01T00:00:00",
     "not_before": "2021-05-01T00:00:00"},
    {"name_value": "other.org",
     "entry_timestamp": "2020-01-01T00:00:00",
     "not_before": "2020-01-01T00:00:00"},
]

CERTSPOTTER = {
    "www.example.com": "2023-03-15",
    "mail.example.com": "2020-07-04",
    "example.com": "2019-01-01",
    "evil-example.com": "2020-01-01",
    "bad name": None,
}

HACKERTARGET = {
    "www.example.com": None,
    "dev.example.com": None,
    "example.com": None,
    "EXAMPLE.com": None,
}


def doh_wild(name, rtype):
    return ["203.0.113.7"] if rtype == "A" else []


def doh_quiet(name, rtype):
    return []


def doh_dead(name, rtype):
    return None


def full_card(doh=doh_quiet, **over):
    kw = {
        "crtsh_entries": lambda d: CRT_ENTRIES,
        "certspotter_fetch": lambda d: CERTSPOTTER,
        "hackertarget_fetch": lambda d: HACKERTARGET,
        "doh_query": doh}
    kw.update(over)
    return bot.subs_census_card("example.com", **kw)


class TestMergeFixture(unittest.TestCase):

    def test_hand_computed_merge(self):
        census = bot.subs_merge("example.com", {
            "crtsh": bot._subs_fetch_crtsh(
                "example.com",
                lambda d: CRT_ENTRIES),
            "certspotter": CERTSPOTTER,
            "hackertarget": HACKERTARGET})
        self.assertEqual(len(census["names"]), 4)
        self.assertEqual(
            set(census["names"]),
            {"www.example.com", "api.example.com",
             "mail.example.com", "dev.example.com"})
        for key in ("crtsh", "certspotter",
                    "hackertarget"):
            info = census["per_source"][key]
            self.assertFalse(info["failed"])
            self.assertEqual(info["returned"], 3)
            self.assertEqual(info["unique"], 1)
        self.assertEqual(
            census["names"]["www.example.com"]
            ["first_seen"], "2023-03-15")
        self.assertEqual(
            census["names"]["api.example.com"]
            ["first_seen"], "2023-04-01")
        self.assertEqual(
            census["names"]["mail.example.com"]
            ["first_seen"], "2020-07-04")
        self.assertIsNone(
            census["names"]["dev.example.com"]
            ["first_seen"])
        self.assertEqual(
            sorted(census["root_sources"]),
            ["certspotter", "crtsh", "hackertarget"])
        self.assertEqual(census["failed"], [])
        self.assertEqual(census["ok_sources"], 3)

    def test_card_renders_fixture(self):
        card = full_card(doh=doh_wild)
        self.assertIn("4 اسماً فرعياً فريداً", card)
        self.assertIn("من 3 من 3 مصادر", card)
        self.assertIn("أعاد 3 اسماً صالحاً — 1 "
                      "منها فريدة", card)
        self.assertIn("النطاق نفسه ظهر في", card)
        self.assertIn("📋 الأسماء (4 من 4)", card)
        self.assertNotIn("\n  • example.com\n", card)
        i_mail = card.index(
            "mail.example.com — 2020-07-04")
        i_www = card.index(
            "www.example.com — 2023-03-15")
        i_api = card.index(
            "api.example.com — 2023-04-01")
        self.assertTrue(i_mail < i_www < i_api)
        self.assertIn("يستخدم Wildcard DNS", card)
        self.assertIn("لم تُمسّ خوادم الهدف", card)


class TestNormalization(unittest.TestCase):

    def test_normalize_rules(self):
        n = bot._subs_normalize
        self.assertEqual(n("WWW.Example.COM."),
                         "www.example.com")
        self.assertEqual(n("*.api.example.com"),
                         "api.example.com")
        self.assertEqual(n(" example.com "),
                         "example.com")
        self.assertIsNone(n(""))
        self.assertIsNone(n("bad name"))
        self.assertIsNone(n("exa mple.com"))
        self.assertIsNone(n("1.2.3.4"))

    def test_merge_rejects_out_of_domain(self):
        census = bot.subs_merge("example.com", {
            "crtsh": {"sub.example.com": None,
                      "example.com.evil.org": None,
                      "notexample.com": None},
            "certspotter": None,
            "hackertarget": None})
        self.assertEqual(set(census["names"]),
                         {"sub.example.com"})
        self.assertEqual(census["ok_sources"], 1)
        self.assertEqual(
            sorted(census["failed"]),
            ["certspotter", "hackertarget"])


class TestSourceFailures(unittest.TestCase):

    def test_one_failure_named_rest_merge(self):
        card = full_card(
            crtsh_entries=lambda d: None)
        self.assertIn("3 اسماً فرعياً فريداً", card)
        self.assertIn("crt.sh (سجلّات الشفافية): "
                      "⚠️ تعذّر هذا المصدر", card)
        self.assertIn("من 2 من 3 مصادر", card)

    def test_all_fail_honest_card(self):
        card = full_card(
            crtsh_entries=lambda d: None,
            certspotter_fetch=lambda d: None,
            hackertarget_fetch=lambda d: None)
        self.assertIn("تعذّرت جميع المصادر "
                      "السلبية", card)
        for label in ("crt.sh", "CertSpotter",
                      "HackerTarget"):
            self.assertIn(label, card)
        self.assertNotIn("📋 الأسماء", card)

    def test_empty_census_is_not_a_failure(self):
        card = full_card(
            crtsh_entries=lambda d: [],
            certspotter_fetch=lambda d: {},
            hackertarget_fetch=lambda d: {})
        self.assertIn("0 اسماً فرعياً فريداً", card)
        self.assertIn("لم تُرجع المصادر الناجحة "
                      "أي اسم فرعي", card)
        self.assertIn("لا تواريخ ظهور متاحة", card)

    def test_crtsh_failure_propagates(self):
        self.assertIsNone(bot._subs_fetch_crtsh(
            "example.com", lambda d: None))


class TestFetchers(unittest.TestCase):

    def test_certspotter_parse_and_min_date(self):
        payload = [
            {"dns_names": ["www.example.com",
                           "example.com"],
             "not_before": "2023-03-15T00:00:00Z"},
            {"dns_names": ["www.example.com"],
             "not_before": "2022-01-01T00:00:00Z"},
            {"dns_names": ["mail.example.com"],
             "not_before": None},
            "junk",
        ]
        with mock.patch.object(
                bot, "_bot_get_json",
                return_value=payload):
            out = bot._subs_fetch_certspotter(
                "example.com")
        self.assertEqual(
            out, {"www.example.com": "2022-01-01",
                  "example.com": "2023-03-15",
                  "mail.example.com": None})

    def test_certspotter_failures(self):
        with mock.patch.object(
                bot, "_bot_get_json",
                side_effect=RuntimeError("down")):
            self.assertIsNone(
                bot._subs_fetch_certspotter(
                    "example.com"))
        with mock.patch.object(
                bot, "_bot_get_json",
                return_value={"not": "a list"}):
            self.assertIsNone(
                bot._subs_fetch_certspotter(
                    "example.com"))

    def test_hackertarget_parse(self):
        text = ("example.com,1.2.3.4\n"
                "www.example.com,5.6.7.8\n"
                "\n")
        with mock.patch.object(
                bot, "_bot_get_text",
                return_value=text):
            out = bot._subs_fetch_hackertarget(
                "example.com")
        self.assertEqual(
            out, {"example.com": None,
                  "www.example.com": None})

    def test_hackertarget_error_and_quota(self):
        for text in (
                "error check your search parameter",
                "API count exceeded - Increase "
                "Quota with Membership", ""):
            with mock.patch.object(
                    bot, "_bot_get_text",
                    return_value=text):
                self.assertIsNone(
                    bot._subs_fetch_hackertarget(
                        "example.com"))
        with mock.patch.object(
                bot, "_bot_get_text",
                side_effect=RuntimeError("down")):
            self.assertIsNone(
                bot._subs_fetch_hackertarget(
                    "example.com"))


class TestWildcard(unittest.TestCase):

    def test_wildcard_states(self):
        self.assertTrue(bot._subs_wildcard(
            "example.com", doh_wild))
        self.assertFalse(bot._subs_wildcard(
            "example.com", doh_quiet))
        self.assertIsNone(bot._subs_wildcard(
            "example.com", doh_dead))
        # one type failed, the other empty -> False
        mixed = lambda n, t: None if t == "A" else []
        self.assertFalse(bot._subs_wildcard(
            "example.com", mixed))

    def test_card_wildcard_lines(self):
        wild = full_card(doh=doh_wild)
        self.assertIn(
            "⚠️ هذا النطاق يستخدم Wildcard DNS — "
            "قد تكون بعض الأسماء وهمية", wild)
        quiet = full_card(doh=doh_quiet)
        self.assertNotIn("Wildcard DNS", quiet)
        dead = full_card(doh=doh_dead)
        self.assertIn("تعذّر فحص Wildcard DNS "
                      "الآن", dead)


class TestCaps(unittest.TestCase):

    def test_names_cap_and_overflow(self):
        many = {f"s{i:03d}.example.com": None
                for i in range(105)}
        card = bot.subs_census_card(
            "example.com",
            crtsh_entries=lambda d: [],
            certspotter_fetch=lambda d: {},
            hackertarget_fetch=lambda d: many,
            doh_query=doh_quiet)
        self.assertIn("105 اسماً فرعياً فريداً",
                      card)
        self.assertIn("📋 الأسماء (100 من 105)",
                      card)
        self.assertIn("…و5 اسماً آخر لم تُعرض",
                      card)
        self.assertIn("s099.example.com", card)
        self.assertNotIn("s100.example.com", card)


class TestHandlers(unittest.TestCase):

    def setUp(self):
        bot.STATE.pop(CHAT, None)
        self.sent = []
        self._send = bot.send
        self._send_long = bot.send_long
        bot.send = lambda cid, text, markup=None: \
            self.sent.append((cid, text))
        bot.send_long = lambda cid, text, \
            markup=None: self.sent.append((cid, text))
        self._patches = [
            mock.patch.object(
                bot, "_crtsh_entries",
                lambda d: CRT_ENTRIES),
            mock.patch.object(
                bot, "_subs_fetch_certspotter",
                lambda d: CERTSPOTTER),
            mock.patch.object(
                bot, "_subs_fetch_hackertarget",
                lambda d: HACKERTARGET),
            mock.patch.object(
                bot, "_doh_query", doh_quiet),
        ]
        for p in self._patches:
            p.start()

    def tearDown(self):
        for p in self._patches:
            p.stop()
        bot.send = self._send
        bot.send_long = self._send_long
        bot.STATE.pop(CHAT, None)

    def msg(self, text, uid=USER):
        return {"chat": {"id": CHAT},
                "from": {"id": uid}, "text": text}

    def texts(self):
        return [t for _c, t in self.sent]

    def test_one_shot_command(self):
        bot.handle_message(self.msg(
            "/subs example.com"))
        self.assertTrue(any(
            "4 اسماً فرعياً فريداً" in t
            for t in self.texts()))
        self.assertNotIn(CHAT, bot.STATE)

    def test_two_step_flow(self):
        bot.handle_message(self.msg("/subs"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "subs_await_domain")
        self.sent.clear()
        bot.handle_message(self.msg("example.com"))
        self.assertTrue(any(
            "معدّاد النطاقات الفرعية" in t
            for t in self.texts()))
        self.assertNotIn(CHAT, bot.STATE)

    def test_invalid_domain_via_flow(self):
        bot.handle_message(self.msg("/subs"))
        self.sent.clear()
        bot.handle_message(self.msg("not a domain"))
        self.assertTrue(any(
            t.startswith("❌") for t in self.texts()))

    def test_callback_button(self):
        with mock.patch.object(bot, "tg",
                               lambda *a, **k: {}):
            bot.handle_callback({
                "id": "cb1", "data": "subs_card",
                "from": {"id": USER},
                "message": {"chat": {"id": CHAT}}})
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "subs_await_domain")

    def test_version_catalog_keyboard(self):
        self.assertEqual(bot.BOT_VERSION, "v12.102")
        self.assertIn("(63) معدّاد النطاقات "
                      "الفرعية السلبي",
                      bot.CATALOG_NOTE)
        flat = str(bot.MAIN_KB)
        self.assertIn("subs_card", flat)
        self.assertIn("معدّاد النطاقات الفرعية",
                      flat)


if __name__ == "__main__":
    unittest.main()
