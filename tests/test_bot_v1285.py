"""Tests for bot v12.85 — «🏢 بطاقة
استخبارات المنظمة» (/orgcard), expert-list
stage E5: ASSEMBLY ONLY — one public
profile of an organization from the bot's
existing legs: registration (one RDAP
read; the registrant entity's org +
country when published, never a personal
name, never a guess), the public-age
triple (three independent dated facts,
sources named, never merged into an
invented age; the «موثّق منذ» line takes
the earliest EXISTING fact at its native
precision), the infrastructure summary
(built by CALLING the v12.81 DNA
classifier helpers/tables), the contacts
the organization publishes on its own
homepage (extracted from the tech leg's
already-fetched body only, and only when
it answered < 400), and the CT surface
line.

Pinned here: the full-populated assembly
fixture (exact section lines); the
redacted-registration card (every absent
field prints «غير منشور»); per-section
failure declarations (RDAP down, CT down,
tech down — the card still renders); the
age triple with three different dates and
the earliest rule in all three orders;
the contacts rules (abuse@ flagged
«قناة إبلاغ», the no-address honest line,
the >5 cap with the overflow counted,
asset-TLD and placeholder exclusions,
case-insensitive dedupe keeping the
first printed form, an error page's
addresses never attributed); the raw
RDAP digest (registrant org/country
extraction, the registrant's personal
name never surfaced); zero storage on
the card path; and the handler flows
(one-shot, two-step, menu callback).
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
os.environ.setdefault("SCAN_APPROVAL_SECRET", "s" * 40)
_fd, _DB = tempfile.mkstemp(suffix=".sqlite3")
os.close(_fd)
os.environ["BOT_DB_PATH"] = _DB

import bot  # noqa: E402

USER = 851001
OTHER = 851002
CHAT = 857851

DOMAIN = "acme-corp.com"


# ------------------------- stub legs

RDAP_INFO = {
    "registrar": "Example Registrar, Inc.",
    "created": "2015-03-02",
    "expires": "2030-03-02",
    "status": ["client transfer prohibited"],
    "registrant_org": "Acme Corp Ltd",
    "registrant_country": "Germany",
}


def rdap_from(info):
    return lambda domain: info


CT_ENTRIES = [
    {"name_value": "acme-corp.com",
     "common_name": "acme-corp.com",
     "entry_timestamp": "2016-01-20T10:00:00",
     "not_before": "2016-01-19T00:00:00",
     "issuer_name": "O=Let's Encrypt, CN=R3"},
    {"name_value": "www.acme-corp.com",
     "common_name": "www.acme-corp.com",
     "entry_timestamp": "2018-05-01T09:00:00",
     "not_before": "2018-04-30T00:00:00",
     "issuer_name": "O=Let's Encrypt, CN=R3"},
    {"name_value": "mail.acme-corp.com",
     "common_name": "mail.acme-corp.com",
     "entry_timestamp": "2020-01-02T09:00:00",
     "not_before": "2020-01-01T00:00:00",
     "issuer_name": "O=DigiCert Inc, CN=DigiCert"},
]
# census: acme-corp.com -> 2016-01-19,
# www -> 2018-04-30, mail -> 2020-01-01.
# count 3, oldest 2016-01-19.


def crtsh_from(entries):
    return lambda domain: entries


WAYBACK_ROWS = [{"ts": "20130715000000"},
                {"ts": "20200101000000"}]
CC_ROWS = [{"ts": "20190601000000"}]
# wayback span (2013, 2020); cc (2019, 2019);
# archive first year 2013 (Wayback Machine).


def arch_from(rows):
    if rows is None:
        return lambda domain: None
    return lambda domain: (rows, False)


DOH_TABLE = {
    ("acme-corp.com", "NS"): [
        "b.ns.cloudflare.com.",
        "a.ns.cloudflare.com."],
    ("acme-corp.com", "MX"): [
        "10 aspmx.l.google.com.",
        "20 alt1.aspmx.l.google.com."],
    ("acme-corp.com", "A"): ["203.0.113.10"],
}


def doh_from(table):
    def query(name, rtype):
        return table.get((name, rtype), [])
    return query


TLS_PROBE = {
    "default": {"ok": True},
    "cert": {"issuer_org": "Let's Encrypt",
             "issuer_cn": "R3",
             "sans": ["acme-corp.com",
                      "www.acme-corp.com"],
             "days_left": 45},
}


def tls_from(probe):
    return lambda host, port=443: probe


IPINFO = {"org": "AS64500 Acme Hosting GmbH",
          "city": "Frankfurt",
          "country": "DE"}


def ipinfo_from(info):
    return lambda ip: info


HOMEPAGE_BODY = (
    "<html><head><title>Acme</title></head>"
    "<body><p>Reach us: info@acme-corp.com"
    " or abuse@acme-corp.com.</p>"
    "<p>Security reports: "
    "security@acme-corp.com</p>"
    "<p>Partners: someone@sub.acme-corp.com"
    "</p><img src=\"logo@2x.png\">"
    "<p>Template: you@example.com</p>"
    "</body></html>")
# extraction, in page order:
# info@ (not a report channel),
# abuse@ (report), security@ (report),
# someone@sub (not); logo@2x.png excluded
# (asset TLD), you@example.com excluded
# (placeholder domain).


def tech_from(fetched):
    return lambda url: fetched


FETCHED_OK = {"final_url": "https://acme-corp.com/",
              "status": 200,
              "headers": {"server": "nginx/1.24.0"},
              "cookies": "", "cookie_names": [],
              "body": HOMEPAGE_BODY,
              "truncated": False}


def full_kw(**over):
    kw = {"rdap_fn": rdap_from(RDAP_INFO),
          "crtsh_entries": crtsh_from(CT_ENTRIES),
          "wayback_fetch": arch_from(WAYBACK_ROWS),
          "cc_fetch": arch_from(CC_ROWS),
          "doh": doh_from(DOH_TABLE),
          "tls_fn": tls_from(TLS_PROBE),
          "tech_fetch": tech_from(FETCHED_OK),
          "ipinfo_fn": ipinfo_from(IPINFO)}
    kw.update(over)
    return kw


# ------------------------- assembly

class CollectTest(unittest.TestCase):

    def test_full_collect(self):
        res = bot.orgcard_collect(
            DOMAIN, **full_kw())
        self.assertEqual(res["domain"], DOMAIN)
        reg = res["reg"]
        self.assertTrue(reg["ok"])
        self.assertEqual(reg["registrar"],
                         "Example Registrar, Inc.")
        self.assertEqual(reg["created"],
                         "2015-03-02")
        self.assertEqual(reg["registrant_org"],
                         "Acme Corp Ltd")
        self.assertEqual(
            reg["registrant_country"], "Germany")
        ct = res["ct"]
        self.assertTrue(ct["ok"])
        self.assertEqual(ct["count"], 3)
        self.assertEqual(
            ct["oldest"],
            datetime.date(2016, 1, 19))
        self.assertEqual(
            res["archive"]["wayback"]["span"],
            (2013, 2020))
        self.assertEqual(
            res["archive"]["commoncrawl"]["span"],
            (2019, 2019))
        infra = res["infra"]
        self.assertEqual(infra["ns"]["provider"],
                         "Cloudflare")
        self.assertEqual(infra["mx"]["provider"],
                         "Google Workspace")
        self.assertEqual(infra["hosting"]["ip"],
                         "203.0.113.10")
        self.assertEqual(
            infra["hosting"]["org"],
            "AS64500 Acme Hosting GmbH")
        self.assertEqual(infra["tls"]["issuer"],
                         "Let's Encrypt")
        tech = res["tech"]
        self.assertTrue(tech["ok"])
        self.assertEqual(
            tech["emails"],
            [("info@acme-corp.com", False),
             ("abuse@acme-corp.com", True),
             ("security@acme-corp.com", True),
             ("someone@sub.acme-corp.com",
              False)])

    def test_refused_target(self):
        res = bot.orgcard_collect(
            "http://", **full_kw())
        self.assertIsNone(res["domain"])
        self.assertIn("❌", res["error"])

    def test_leg_failures_are_sections(self):
        def boom(*a, **k):
            raise RuntimeError("down")
        res = bot.orgcard_collect(
            DOMAIN,
            **full_kw(rdap_fn=boom,
                      crtsh_entries=boom,
                      tech_fetch=boom))
        self.assertFalse(res["reg"]["ok"])
        self.assertFalse(res["ct"]["ok"])
        self.assertFalse(res["tech"]["ok"])
        self.assertTrue(res["infra"]["ns"]["ok"])


class FullCardTest(unittest.TestCase):

    def test_full_card_lines(self):
        card = bot.orgcard_card_lookup(
            DOMAIN, **full_kw())
        self.assertIn(
            "🏢 بطاقة استخبارات المنظمة — "
            "acme-corp.com", card)
        self.assertIn(
            "المسجّل: Example Registrar, Inc.",
            card)
        self.assertIn("تاريخ الإنشاء: 2015-03-02",
                      card)
        self.assertIn("انتهاء التسجيل: 2030-03-02",
                      card)
        self.assertIn(
            "الحالة: client transfer prohibited",
            card)
        self.assertIn(
            "منظمة المسجِّل (المالك المسجّل): "
            "Acme Corp Ltd", card)
        self.assertIn("بلد المسجِّل: Germany",
                      card)
        # no field-level «غير منشور» (the word
        # itself appears once, inside the
        # doctrine line that names the rule)
        self.assertNotIn(": غير منشور", card)
        # the age triple, three sources named
        self.assertIn(
            "• إنشاء النطاق (RDAP): 2015-03-02",
            card)
        self.assertIn(
            "• أول شهادة (سجلّات الشفافية): "
            "2016-01-19", card)
        self.assertIn(
            "• أول لقطة أرشيف: 2013 "
            "(Wayback Machine)", card)
        # earliest of the three is the archive
        # year, at native (year) precision
        self.assertIn(
            "🏁 حضور علني موثّق منذ: 2013 — "
            "بحسب أول لقطة أرشيف "
            "(Wayback Machine)", card)
        # infrastructure summary
        self.assertIn("🌐 مزوّد DNS: Cloudflare",
                      card)
        self.assertIn(
            "✉️ مزوّد البريد: Google Workspace",
            card)
        self.assertIn(
            "🖥️ الاستضافة: 203.0.113.10 — "
            "AS64500 Acme Hosting GmbH "
            "(Frankfurt، DE)", card)
        self.assertIn(
            "🔐 مُصدِر الشهادة: Let's Encrypt",
            card)
        # published contacts
        self.assertIn("• info@acme-corp.com",
                      card)
        self.assertIn(
            "• abuse@acme-corp.com — 📣 قناة "
            "إبلاغ", card)
        self.assertIn(
            "• security@acme-corp.com — 📣 "
            "قناة إبلاغ", card)
        self.assertIn(
            "• someone@sub.acme-corp.com", card)
        self.assertNotIn("logo@2x", card)
        self.assertNotIn("you@example.com",
                         card)
        # surface line
        self.assertIn(
            "📜 سجلّات الشفافية: 3 اسماً "
            "معروفاً", card)
        self.assertIn("بصمات التقنية", card)
        self.assertIn("الخادم: nginx/1.24.0",
                      card)
        # the verbatim deeper-tools footer
        self.assertIn(
            "للتعمق: /twin للخريطة الكاملة، "
            "/relmap للعلاقات، /history للخط "
            "الزمني", card)
        self.assertIn("ولا يُخزَّن شيء", card)


class RedactedRegistrationTest(unittest.TestCase):

    def test_absent_fields_print_unpublished(self):
        card = bot.orgcard_card_lookup(
            DOMAIN, **full_kw(rdap_fn=rdap_from(
                {"created": "2018-01-01"})))
        self.assertIn("المسجّل: غير منشور", card)
        self.assertIn("تاريخ الإنشاء: 2018-01-01",
                      card)
        self.assertIn("انتهاء التسجيل: غير منشور",
                      card)
        self.assertIn("الحالة: غير منشور", card)
        self.assertIn(
            "منظمة المسجِّل (المالك المسجّل): "
            "غير منشور", card)
        self.assertIn("بلد المسجِّل: غير منشور",
                      card)
        # five absent fields, each printing
        # «غير منشور» (the doctrine line's
        # own mention is not field-level)
        self.assertEqual(
            card.count(": غير منشور"), 5)


class FailureDeclarationTest(unittest.TestCase):

    def test_rdap_down(self):
        card = bot.orgcard_card_lookup(
            DOMAIN, **full_kw(
                rdap_fn=rdap_from(None)))
        self.assertIn(
            "⚠️ تعذّر جلب بيانات التسجيل الآن",
            card)
        self.assertIn(
            "• إنشاء النطاق (RDAP): ⚠️ تعذّر "
            "قياسه الآن", card)
        # the rest of the card still renders
        self.assertIn("🌐 مزوّد DNS: Cloudflare",
                      card)
        self.assertIn("abuse@acme-corp.com",
                      card)

    def test_ct_down(self):
        card = bot.orgcard_card_lookup(
            DOMAIN, **full_kw(
                crtsh_entries=lambda d: None))
        self.assertIn(
            "• أول شهادة (سجلّات الشفافية): "
            "⚠️ تعذّر قياسها الآن", card)
        self.assertIn(
            "📜 سجلّات الشفافية: ⚠️ تعذّر "
            "قياسها الآن", card)
        self.assertIn(
            "المسجّل: Example Registrar, Inc.",
            card)

    def test_tech_down(self):
        def boom(url):
            raise RuntimeError("no route")
        card = bot.orgcard_card_lookup(
            DOMAIN, **full_kw(tech_fetch=boom))
        self.assertIn(
            "⚠️ تعذّرت زيارة الصفحة الرئيسية "
            "الآن", card)
        self.assertIn(
            "👆 بصمات التقنية: ⚠️ تعذّر قياسها "
            "الآن", card)
        self.assertIn("بلد المسجِّل: Germany",
                      card)

    def test_archive_both_down(self):
        card = bot.orgcard_card_lookup(
            DOMAIN, **full_kw(
                wayback_fetch=arch_from(None),
                cc_fetch=arch_from(None)))
        self.assertIn(
            "• أول لقطة أرشيف: ⚠️ تعذّر قياسها "
            "من المصدرين الآن", card)


# ------------------------- the age triple

class AgeFactsTest(unittest.TestCase):

    def _facts(self, **over):
        res = bot.orgcard_collect(
            DOMAIN, **full_kw(**over))
        return bot._orgcard_age_facts(res)

    def test_archive_year_is_earliest(self):
        facts = self._facts()
        day, display, source = min(
            facts, key=lambda f: f[0])
        self.assertEqual(display, "2013")
        self.assertIn("أرشيف", source)

    def test_rdap_creation_is_earliest(self):
        facts = self._facts(
            wayback_fetch=arch_from(
                [{"ts": "20190101000000"}]),
            cc_fetch=arch_from(
                [{"ts": "20200101000000"}]))
        day, display, source = min(
            facts, key=lambda f: f[0])
        self.assertEqual(display, "2015-03-02")
        self.assertIn("RDAP", source)

    def test_ct_is_earliest(self):
        facts = self._facts(
            rdap_fn=rdap_from(
                {"created": "2021-06-01"}),
            wayback_fetch=arch_from([]),
            cc_fetch=arch_from([]))
        day, display, source = min(
            facts, key=lambda f: f[0])
        self.assertEqual(display, "2016-01-19")
        self.assertIn("الشفافية", source)

    def test_failed_source_does_not_compete(self):
        facts = self._facts(
            rdap_fn=rdap_from(None))
        self.assertEqual(len(facts), 2)
        self.assertFalse(any(
            "RDAP" in source
            for _d, _disp, source in facts))

    def test_no_facts_at_all(self):
        card = bot.orgcard_card_lookup(
            DOMAIN, **full_kw(
                rdap_fn=rdap_from(None),
                crtsh_entries=lambda d: [],
                wayback_fetch=arch_from([]),
                cc_fetch=arch_from([])))
        self.assertIn(
            "🏁 لا تاريخ علني قابل للتوثيق من "
            "المصادر الثلاثة الآن", card)


# ------------------------- contacts rules

class EmailsTest(unittest.TestCase):

    def test_extraction_rules(self):
        body = ("Info@Acme-Corp.com and "
                "info@acme-corp.com again; "
                "abuse+reports@acme-corp.com; "
                "icon@2x.svg; x@example.org; "
                "a@b.co")
        out = bot._orgcard_emails(body)
        self.assertEqual(
            out,
            [("Info@Acme-Corp.com", False),
             ("abuse+reports@acme-corp.com",
              True),
             ("a@b.co", False)])

    def test_no_addresses_honest_line(self):
        fetched = dict(FETCHED_OK,
                       body="<html>no mail</html>")
        card = bot.orgcard_card_lookup(
            DOMAIN, **full_kw(
                tech_fetch=tech_from(fetched)))
        self.assertIn(
            "لا عناوين منشورة في الصفحة "
            "الرئيسية", card)

    def test_cap_and_overflow_counted(self):
        body = " ".join(
            f"user{i}@acme-corp.com"
            for i in range(7))
        fetched = dict(FETCHED_OK, body=body)
        card = bot.orgcard_card_lookup(
            DOMAIN, **full_kw(
                tech_fetch=tech_from(fetched)))
        self.assertIn("user0@acme-corp.com", card)
        self.assertIn("user4@acme-corp.com", card)
        self.assertNotIn("user5@acme-corp.com",
                         card)
        self.assertIn("وو2 عنواناً آخر في الصفحة",
                      card)

    def test_error_page_never_attributed(self):
        fetched = dict(
            FETCHED_OK, status=403,
            body="Forbidden — mail "
                 "abuse@acme-corp.com")
        card = bot.orgcard_card_lookup(
            DOMAIN, **full_kw(
                tech_fetch=tech_from(fetched)))
        self.assertIn(
            "الصفحة الرئيسية أعادت حالة 403",
            card)
        self.assertNotIn("abuse@acme-corp.com",
                         card)


# ------------------------- the RDAP digest

RAW_RDAP = {
    "objectClassName": "domain",
    "ldhName": "acme-corp.com",
    "events": [
        {"eventAction": "registration",
         "eventDate": "2015-03-02T10:00:00Z"},
        {"eventAction": "expiration",
         "eventDate": "2030-03-02T10:00:00Z"}],
    "status": ["client transfer prohibited"],
    "entities": [
        {"roles": ["registrar"],
         "vcardArray": ["vcard", [
             ["fn", {}, "text",
              "Example Registrar, Inc."]]]},
        {"roles": ["registrant"],
         "vcardArray": ["vcard", [
             ["fn", {}, "text", "Jane Private"],
             ["org", {}, "text", "Acme Corp Ltd"],
             ["adr", {}, "text",
              ["", "", "1 Main St", "Berlin",
               "", "10115", "Germany"]]]]}],
}


class RdapDigestTest(unittest.TestCase):

    def test_registrant_org_country(self):
        with mock.patch.object(
                bot, "_bot_get_json",
                lambda url, timeout=15: RAW_RDAP):
            info = bot._orgcard_rdap(DOMAIN)
        self.assertEqual(info["registrar"],
                         "Example Registrar, Inc.")
        self.assertEqual(info["created"],
                         "2015-03-02")
        self.assertEqual(info["expires"],
                         "2030-03-02")
        self.assertEqual(info["registrant_org"],
                         "Acme Corp Ltd")
        self.assertEqual(
            info["registrant_country"], "Germany")
        # the registrant's personal name is
        # never surfaced anywhere in the digest
        self.assertNotIn(
            "Jane Private",
            " ".join(str(v) for v in
                     info.values()))

    def test_redacted_registry(self):
        raw = {"events": [
            {"eventAction": "registration",
             "eventDate": "2018-01-01T00:00:00Z"}]}
        with mock.patch.object(
                bot, "_bot_get_json",
                lambda url, timeout=15: raw):
            info = bot._orgcard_rdap(DOMAIN)
        self.assertEqual(info,
                         {"created": "2018-01-01"})

    def test_failure_and_errorcode(self):
        def boom(url, timeout=15):
            raise RuntimeError("down")
        with mock.patch.object(
                bot, "_bot_get_json", boom):
            self.assertIsNone(
                bot._orgcard_rdap(DOMAIN))
        with mock.patch.object(
                bot, "_bot_get_json",
                lambda url, timeout=15:
                {"errorCode": 404}):
            self.assertIsNone(
                bot._orgcard_rdap(DOMAIN))


# ------------------------- zero storage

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


class PrivacyTest(unittest.TestCase):

    def test_zero_storage(self):
        log = []
        real_db = bot.db

        def spy_db(*a, **k):
            return _SpyConn(real_db(*a, **k), log)

        with mock.patch.object(bot, "db", spy_db):
            card = bot.orgcard_card_lookup(
                DOMAIN, **full_kw())
        self.assertIn("بطاقة استخبارات", card)
        self.assertEqual(log, [])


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
        self._patches = [
            mock.patch.object(
                bot, "_bot_get_json",
                lambda url, timeout=15: RAW_RDAP),
            mock.patch.object(
                bot, "_doh_query",
                doh_from(DOH_TABLE)),
            mock.patch.object(
                bot, "_crtsh_entries",
                crtsh_from(CT_ENTRIES)),
            mock.patch.object(
                bot, "_arch_fetch_wayback",
                arch_from(WAYBACK_ROWS)),
            mock.patch.object(
                bot, "_arch_fetch_commoncrawl",
                arch_from(CC_ROWS)),
            mock.patch.object(
                bot, "tls_probe",
                tls_from(TLS_PROBE)),
            mock.patch.object(
                bot, "_tech_fetch",
                tech_from(FETCHED_OK)),
            mock.patch.object(
                bot, "_ipinfo_lookup",
                ipinfo_from(IPINFO))]
        for p in self._patches:
            p.start()

    def tearDown(self):
        for p in self._patches:
            p.stop()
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
                "message": {"chat": {"id": CHAT}}})

    def texts(self):
        return [t for _c, t, _m in self.sent]

    def test_one_shot(self):
        bot.handle_message(
            self.msg("/orgcard acme-corp.com"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "بطاقة استخبارات المنظمة" in t
            for t in self.texts()))
        self.assertTrue(any(
            "Acme Corp Ltd" in t
            for t in self.texts()))

    def test_two_step(self):
        bot.handle_message(self.msg("/orgcard"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "orgcard_await_domain")
        bot.handle_message(
            self.msg("acme-corp.com"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "حضور علني موثّق منذ: 2013" in t
            for t in self.texts()))

    def test_callback(self):
        self.cb("orgcard_card")
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "orgcard_await_domain")
        self.assertTrue(any(
            "بطاقة استخبارات المنظمة" in t
            for t in self.texts()))


# ------------------------- wiring

class CatalogAndVersionTest(unittest.TestCase):

    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.103")

    def test_catalog_item(self):
        self.assertIn("(84) بطاقة استخبارات "
                      "المنظمة", bot.CATALOG_NOTE)

    def test_keyboard_button(self):
        flat = [item for row in
                bot.MAIN_KB["inline_keyboard"]
                for item in row]
        callbacks = {item["callback_data"]
                     for item in flat}
        self.assertIn("orgcard_card", callbacks)
        texts = {item["text"] for item in flat}
        self.assertIn("🏢 بطاقة استخبارات "
                      "المنظمة", texts)


if __name__ == "__main__":
    unittest.main()
