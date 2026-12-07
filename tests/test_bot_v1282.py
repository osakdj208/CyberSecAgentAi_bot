"""Tests for bot v12.82 — «🕰️ آلة
زمن الأصول» (/history) + «🎣 مؤشرات
CNAME المعلّق» (/dangle), stage E2 of
the expert list: two views over PUBLIC
LOG / INDEX / DNS data with dates.

Pinned here: the hand-computed CT
timeline fixture (earliest names +
per-year issuer counts exact, issuer
changes visible), the issuer-label rule
(O= then CN= then raw DN), per-source
archive spans, per-source failure
declarations, the spec dangle fixture
(one dangling, one healthy CNAME, one
no-CNAME, one lookup-failure -> exactly
1 flagged, counts exact, the failure NOT
flagged), the target-lookup-failure rule
(uncheckable, never dangling), the
30-name check cap with extras counted,
the census-failure card, the doctrine
line verbatim, handler flows for both
commands, and zero storage on both card
paths.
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

USER = 801201
CHAT = 809201


# ------------------------- stub legs

def doh_stub(table, calls=None):
    """table: {(name, rtype): value}; a
    missing key answers [] (no record);
    an explicit None is a failed lookup."""
    def query(name, rtype):
        if calls is not None:
            calls.append((name, rtype))
        return table.get((name, rtype), [])
    return query


def crtsh_entries_stub(entries):
    """entries: a list of crt.sh-shaped
    dicts, or None (the query failed)."""
    return lambda domain: entries


def arch_stub(rows, truncated=False):
    """An archive collector stub: rows is
    a list of {url, ts, status, mime}, or
    None (the index failed)."""
    if rows is None:
        return lambda domain: None
    return lambda domain: (rows, truncated)


def _entry(names, issuer, not_before,
           entry_ts=None):
    return {
        "name_value": "\n".join(names),
        "common_name": names[0],
        "issuer_name": issuer,
        "not_before": not_before,
        "entry_timestamp": entry_ts
        if entry_ts is not None
        else not_before}


# The hand-computed history fixture: six
# entries over four years and three
# issuers, one undated name, one undated
# entry.
HISTORY_ENTRIES = [
    _entry(["example.com"],
           "C=US, O=Let's Encrypt, CN=R12",
           "2019-03-04T00:00:00",
           "2019-03-05T00:00:00"),
    _entry(["www.example.com", "example.com"],
           "C=US, O=Let's Encrypt, CN=R12",
           "2020-06-01T00:00:00"),
    _entry(["api.example.com"],
           "C=US, O=DigiCert Inc, "
           "CN=DigiCert TLS RSA SHA256 2020 CA1",
           "2020-01-15T00:00:00"),
    _entry(["api.example.com"],
           "C=US, O=Let's Encrypt, CN=R12",
           "2021-02-02T00:00:00"),
    _entry(["mail.example.com"],
           "C=US, CN=Some CA Without Org",
           "2018-07-09T00:00:00"),
    _entry(["old.example.com"], "", "", ""),
]

WAYBACK_ROWS = [
    {"url": "http://example.com/",
     "ts": "20130504000000", "status": "200",
     "mime": "text/html"},
    {"url": "http://example.com/about",
     "ts": "20260102000000", "status": "200",
     "mime": "text/html"},
    {"url": "http://example.com/x",
     "ts": "20190707000000", "status": "404",
     "mime": "text/html"},
]
CC_ROWS = [
    {"url": "http://example.com/",
     "ts": "20240101000000", "status": "200",
     "mime": "text/html"},
]

HISTORY_KW = {
    "crtsh_entries": crtsh_entries_stub(
        HISTORY_ENTRIES),
    "wayback_fetch": arch_stub(WAYBACK_ROWS),
    "cc_fetch": arch_stub(CC_ROWS),
}


# ------------------------- issuer label

class IssuerLabelTest(unittest.TestCase):

    def test_org_component_wins(self):
        self.assertEqual(
            bot._hist_issuer_label(
                {"issuer_name":
                 "C=US, O=Let's Encrypt, CN=R12"}),
            "Let's Encrypt")

    def test_cn_fallback(self):
        self.assertEqual(
            bot._hist_issuer_label(
                {"issuer_name":
                 "C=US, CN=Some CA Without Org"}),
            "Some CA Without Org")

    def test_raw_dn_fallback(self):
        self.assertEqual(
            bot._hist_issuer_label(
                {"issuer_name": "C=US, ST=Texas"}),
            "C=US, ST=Texas")

    def test_missing_issuer(self):
        self.assertEqual(
            bot._hist_issuer_label(
                {"issuer_name": ""}),
            "جهة إصدار غير مذكورة")
        self.assertEqual(
            bot._hist_issuer_label({}),
            "جهة إصدار غير مذكورة")


# ------------------------- history

class HistoryCollectTest(unittest.TestCase):

    def test_hand_computed_timeline(self):
        res = bot.history_collect(
            "example.com", **HISTORY_KW)
        self.assertEqual(res["domain"],
                         "example.com")
        ct = res["ct"]
        self.assertTrue(ct["ok"])
        self.assertEqual(ct["entries"], 6)
        self.assertEqual(ct["names"], 5)
        self.assertEqual(ct["undated_names"], 1)
        self.assertEqual(ct["undated_entries"], 1)
        import datetime
        self.assertEqual(
            ct["dated"],
            [(datetime.date(2018, 7, 9),
              "mail.example.com"),
             (datetime.date(2019, 3, 4),
              "example.com"),
             (datetime.date(2020, 1, 15),
              "api.example.com"),
             (datetime.date(2020, 6, 1),
              "www.example.com")])
        self.assertEqual(
            ct["years"],
            [(2018, [("Some CA Without Org", 1)]),
             (2019, [("Let's Encrypt", 1)]),
             (2020, [("DigiCert Inc", 1),
                     ("Let's Encrypt", 1)]),
             (2021, [("Let's Encrypt", 1)])])

    def test_archive_spans(self):
        res = bot.history_collect(
            "example.com", **HISTORY_KW)
        wb = res["archive"]["wayback"]
        cc = res["archive"]["commoncrawl"]
        self.assertTrue(wb["ok"])
        self.assertEqual(wb["span"], (2013, 2026))
        self.assertEqual(wb["rows"], 3)
        self.assertFalse(wb["truncated"])
        self.assertTrue(cc["ok"])
        self.assertEqual(cc["span"], (2024, 2024))
        self.assertEqual(cc["rows"], 1)

    def test_card_renders_fixture(self):
        card = bot.history_card_lookup(
            "example.com", **HISTORY_KW)
        self.assertIn("🕰️ آلة زمن الأصول — "
                      "example.com", card)
        self.assertIn(
            "أقدم ظهور: mail.example.com — "
            "منذ 2018-07-09", card)
        self.assertIn(
            "• www.example.com — 2020-06-01",
            card)
        self.assertIn(
            "2018: Some CA Without Org ×1",
            card)
        self.assertIn(
            "2020: DigiCert Inc ×1 • "
            "Let's Encrypt ×1", card)
        self.assertIn(
            "2021: Let's Encrypt ×1", card)
        self.assertIn("(6 شهادة مفهرسة)", card)
        self.assertIn("و1 اسماً بلا تاريخ", card)
        self.assertIn("و1 شهادة بلا تاريخ", card)
        self.assertIn(
            "Wayback Machine: من 2013 إلى "
            "2026 (3 صفاً في الفهرس)", card)
        self.assertIn(
            "Common Crawl: من 2024 إلى 2024 "
            "(1 صفاً في الفهرس)", card)

    def test_source_failures_declared(self):
        kw = {
            "crtsh_entries":
                crtsh_entries_stub(None),
            "wayback_fetch": arch_stub(None),
            "cc_fetch": arch_stub([])}
        res = bot.history_collect(
            "example.com", **kw)
        self.assertFalse(res["ct"]["ok"])
        self.assertFalse(
            res["archive"]["wayback"]["ok"])
        self.assertTrue(
            res["archive"]["commoncrawl"]["ok"])
        card = bot.history_card_lookup(
            "example.com", **kw)
        self.assertIn(
            "تعذّر جلب سجلّات الشفافية الآن",
            card)
        self.assertIn(
            "Wayback Machine: ⚠️ تعذّر جلب "
            "الفهرس الآن", card)
        self.assertIn(
            "Common Crawl: لا لقطات مفهرسة",
            card)

    def test_empty_ct_is_honest_zero(self):
        kw = {
            "crtsh_entries":
                crtsh_entries_stub([]),
            "wayback_fetch": arch_stub(
                WAYBACK_ROWS),
            "cc_fetch": arch_stub(CC_ROWS)}
        card = bot.history_card_lookup(
            "example.com", **kw)
        self.assertIn(
            "لا شهادات منشورة لهذا النطاق",
            card)
        self.assertIn("Wayback Machine", card)

    def test_truncated_span_declared(self):
        kw = {
            "crtsh_entries":
                crtsh_entries_stub(
                    HISTORY_ENTRIES),
            "wayback_fetch": arch_stub(
                WAYBACK_ROWS, truncated=True),
            "cc_fetch": arch_stub(CC_ROWS)}
        card = bot.history_card_lookup(
            "example.com", **kw)
        self.assertIn("بلغ سقف الصفوف", card)

    def test_bad_target_refused(self):
        res = bot.history_collect(
            "not a domain!!", **HISTORY_KW)
        self.assertIsNone(res["domain"])
        card = bot.history_card_lookup(
            "not a domain!!", **HISTORY_KW)
        self.assertTrue(card.startswith("❌"))


# ------------------------- dangle

def _dangle_entries():
    names = ["example.com",
             "dangle.example.com",
             "healthy.example.com",
             "plain.example.com",
             "broken.example.com"]
    return [_entry([n], "C=US, O=Let's Encrypt",
                   "2024-01-01T00:00:00")
            for n in names]


DANGLE_DOH = {
    ("example.com", "CNAME"): [],
    ("dangle.example.com", "CNAME"):
        ["gone.provider.net."],
    ("gone.provider.net", "A"): [],
    ("gone.provider.net", "AAAA"): [],
    ("healthy.example.com", "CNAME"):
        ["live.provider.net."],
    ("live.provider.net", "A"):
        ["203.0.113.5"],
    ("live.provider.net", "AAAA"): [],
    ("plain.example.com", "CNAME"): [],
    ("broken.example.com", "CNAME"): None,
}

DANGLE_KW = {
    "crtsh_entries": crtsh_entries_stub(
        _dangle_entries()),
    "doh": doh_stub(DANGLE_DOH),
}


class DangleCollectTest(unittest.TestCase):

    def test_spec_fixture_exact(self):
        res = bot.dangle_collect(
            "example.com", **DANGLE_KW)
        self.assertTrue(res["census_ok"])
        self.assertEqual(res["total"], 5)
        self.assertEqual(res["checked"], 5)
        self.assertEqual(res["extras"], 0)
        self.assertEqual(
            res["flagged"],
            [("dangle.example.com",
              ["gone.provider.net"])])
        self.assertEqual(res["healthy"], 1)
        self.assertEqual(res["no_cname"], 2)
        self.assertEqual(res["uncheckable"], 1)
        self.assertEqual(
            len(res["flagged"]) + res["healthy"]
            + res["no_cname"]
            + res["uncheckable"],
            res["checked"])

    def test_card_renders_fixture(self):
        card = bot.dangle_card_lookup(
            "example.com", **DANGLE_KW)
        self.assertIn(
            "🎣 مؤشرات CNAME المعلّق — "
            "example.com", card)
        self.assertIn(bot._DANGLE_DOCTRINE,
                      card)
        self.assertIn("فُحص 5 اسماً", card)
        self.assertIn(
            "🚩 مؤشرات معلّقة (1 اسماً)", card)
        self.assertIn(
            "• dangle.example.com → "
            "gone.provider.net", card)
        self.assertIn(
            "أسماء ذات CNAME سليم الحلّ: 1",
            card)
        self.assertIn("أسماء بلا CNAME: 2",
                      card)
        self.assertIn("تعذّر فحصها: 1", card)
        # the failed lookup is never dressed
        # as dangling
        self.assertNotIn(
            "broken.example.com →", card)

    def test_target_lookup_failure_uncheckable(
            self):
        entries = [_entry(
            ["unknown.example.com"],
            "C=US, O=Let's Encrypt",
            "2024-01-01T00:00:00")]
        table = {
            ("example.com", "CNAME"): [],
            ("unknown.example.com", "CNAME"):
                ["maybe.provider.net."],
            ("maybe.provider.net", "A"): None,
            ("maybe.provider.net", "AAAA"): [],
        }
        res = bot.dangle_collect(
            "example.com",
            crtsh_entries=crtsh_entries_stub(
                entries),
            doh=doh_stub(table))
        self.assertEqual(res["flagged"], [])
        self.assertEqual(res["healthy"], 0)
        self.assertEqual(res["uncheckable"], 1)

    def test_aaaa_only_target_is_healthy(self):
        entries = [_entry(
            ["v6.example.com"],
            "C=US, O=Let's Encrypt",
            "2024-01-01T00:00:00")]
        table = {
            ("example.com", "CNAME"): [],
            ("v6.example.com", "CNAME"):
                ["v6.provider.net."],
            ("v6.provider.net", "A"): [],
            ("v6.provider.net", "AAAA"):
                ["2001:db8::1"],
        }
        res = bot.dangle_collect(
            "example.com",
            crtsh_entries=crtsh_entries_stub(
                entries),
            doh=doh_stub(table))
        self.assertEqual(res["healthy"], 1)
        self.assertEqual(res["flagged"], [])

    def test_nxdomain_target_is_dangling(self):
        # _doh_query answers [] for NXDOMAIN
        # exactly as for an empty answer —
        # both are «no address today».
        entries = [_entry(
            ["dead.example.com"],
            "C=US, O=Let's Encrypt",
            "2024-01-01T00:00:00")]
        table = {
            ("example.com", "CNAME"): [],
            ("dead.example.com", "CNAME"):
                ["dead.provider.net."],
            ("dead.provider.net", "A"): [],
            ("dead.provider.net", "AAAA"): [],
        }
        res = bot.dangle_collect(
            "example.com",
            crtsh_entries=crtsh_entries_stub(
                entries),
            doh=doh_stub(table))
        self.assertEqual(
            res["flagged"],
            [("dead.example.com",
              ["dead.provider.net"])])

    def test_check_cap_and_extras(self):
        names = ["example.com"] + [
            f"n{i:02d}.example.com"
            for i in range(1, 36)]
        entries = [_entry(
            [n], "C=US, O=Let's Encrypt",
            "2024-01-01T00:00:00")
            for n in names]
        calls = []
        res = bot.dangle_collect(
            "example.com",
            crtsh_entries=crtsh_entries_stub(
                entries),
            doh=doh_stub({}, calls))
        self.assertEqual(res["total"], 36)
        self.assertEqual(res["checked"], 30)
        self.assertEqual(res["extras"], 6)
        cname_calls = [c for c in calls
                       if c[1] == "CNAME"]
        self.assertEqual(len(cname_calls), 30)
        card = bot.dangle_card_lookup(
            "example.com",
            crtsh_entries=crtsh_entries_stub(
                entries),
            doh=doh_stub({}))
        self.assertIn("6 اسماً إضافياً لم "
                      "يُفحص", card)

    def test_census_failure_card(self):
        res = bot.dangle_collect(
            "example.com",
            crtsh_entries=crtsh_entries_stub(
                None),
            doh=doh_stub({}))
        self.assertFalse(res["census_ok"])
        card = bot.dangle_card_lookup(
            "example.com",
            crtsh_entries=crtsh_entries_stub(
                None),
            doh=doh_stub({}))
        self.assertIn("لا فحص بلا تعداد",
                      card)

    def test_empty_census(self):
        card = bot.dangle_card_lookup(
            "example.com",
            crtsh_entries=crtsh_entries_stub(
                []),
            doh=doh_stub({}))
        self.assertIn("لا أسماء في تعداد",
                      card)

    def test_no_dangling_card(self):
        entries = [_entry(
            ["plain.example.com"],
            "C=US, O=Let's Encrypt",
            "2024-01-01T00:00:00")]
        card = bot.dangle_card_lookup(
            "example.com",
            crtsh_entries=crtsh_entries_stub(
                entries),
            doh=doh_stub({}))
        self.assertIn("مؤشرات معلّقة: لا شيء",
                      card)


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


class PrivacyTests(unittest.TestCase):

    def test_zero_storage_both_cards(self):
        log = []
        real_db = bot.db

        def spy_db(*a, **k):
            return _SpyConn(real_db(*a, **k),
                            log)

        with mock.patch.object(bot, "db",
                               spy_db):
            hist = bot.history_card_lookup(
                "example.com", **HISTORY_KW)
            dang = bot.dangle_card_lookup(
                "example.com", **DANGLE_KW)
        self.assertIn("آلة زمن الأصول", hist)
        self.assertIn("مؤشرات CNAME", dang)
        self.assertEqual(log, [])


# ------------------------- handler flows

def _merged_crtsh():
    entries = list(HISTORY_ENTRIES) + \
        _dangle_entries()
    return crtsh_entries_stub(entries)


def _merged_doh():
    table = dict(DANGLE_DOH)
    return doh_stub(table)


class HandlerFlowTest(unittest.TestCase):

    def setUp(self):
        bot.STATE.clear()
        self.sent = []
        self._send = bot.send
        self._send_long = bot.send_long

        def fake_send(cid, text, markup=None):
            self.sent.append((cid, text,
                              markup))

        def fake_long(cid, text, markup=None):
            self.sent.append((cid, text,
                              markup))

        bot.send = fake_send
        bot.send_long = fake_long
        self._patches = [
            mock.patch.object(
                bot, "_doh_query",
                _merged_doh()),
            mock.patch.object(
                bot, "_crtsh_entries",
                _merged_crtsh()),
            mock.patch.object(
                bot, "_arch_fetch_wayback",
                arch_stub(WAYBACK_ROWS)),
            mock.patch.object(
                bot, "_arch_fetch_commoncrawl",
                arch_stub(CC_ROWS))]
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
                "message": {"chat":
                            {"id": CHAT}}})

    def texts(self):
        return [t for _c, t, _m in self.sent]

    def test_history_one_shot(self):
        bot.handle_message(
            self.msg("/history example.com"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "آلة زمن الأصول" in t
            for t in self.texts()))

    def test_history_two_step(self):
        bot.handle_message(self.msg("/history"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "history_await_domain")
        self.assertTrue(any(
            "آلة زمن الأصول" in t
            for t in self.texts()))
        bot.handle_message(
            self.msg("example.com"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "أقدم ظهور" in t
            for t in self.texts()))

    def test_history_callback(self):
        self.cb("history_card")
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "history_await_domain")
        self.assertTrue(any(
            "آلة زمن الأصول" in t
            for t in self.texts()))

    def test_dangle_one_shot(self):
        bot.handle_message(
            self.msg("/dangle example.com"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "مؤشرات معلّقة (1 اسماً)" in t
            for t in self.texts()))

    def test_dangle_two_step(self):
        bot.handle_message(self.msg("/dangle"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "dangle_await_domain")
        bot.handle_message(
            self.msg("example.com"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "مؤشرات CNAME" in t
            for t in self.texts()))

    def test_dangle_callback(self):
        self.cb("dangle_card")
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "dangle_await_domain")
        self.assertTrue(any(
            "مؤشرات CNAME" in t
            for t in self.texts()))


# ------------------------- wiring

class CatalogAndVersionTest(unittest.TestCase):

    def test_version(self):
        self.assertEqual(bot.BOT_VERSION,
                         "v12.101")

    def test_catalog_items(self):
        self.assertIn("(80) آلة زمن الأصول",
                      bot.CATALOG_NOTE)
        self.assertIn("(81) مؤشرات CNAME "
                      "المعلّق", bot.CATALOG_NOTE)

    def test_keyboard_buttons(self):
        flat = [item for row in
                bot.MAIN_KB["inline_keyboard"]
                for item in row]
        callbacks = {item["callback_data"]
                     for item in flat}
        self.assertIn("history_card", callbacks)
        self.assertIn("dangle_card", callbacks)


if __name__ == "__main__":
    unittest.main()
