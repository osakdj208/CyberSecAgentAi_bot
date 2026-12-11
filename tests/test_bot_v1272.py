"""Tests for bot v12.72 — «حارس
البارامترات + مقياس الانعكاس بالقناري»
(/params + /canary), stage T4 of the
students' 100-tool table queue.

Part 1 is a public-corpus census (the
v12.70 archive collectors; zero target
contact) with a hand-computed family
classification fixture. Part 2 is gated:
the gate-enforcement tests assert with a
COUNTING fetcher that no fetch happens
before the admin's approval, that a
non-admin cannot approve, and that the
approval delivers the result card to the
requester.
"""
import os
import sys
import tempfile
import unittest
import urllib.parse
from unittest import mock

sys.path.insert(0, os.path.join(
    os.path.dirname(__file__), ".."))
os.environ.setdefault("ENGINE_API_TOKEN",
                      "test")
os.environ.setdefault("SCAN_APPROVAL_SECRET",
                      "s" * 40)
_fd, _DB = tempfile.mkstemp(suffix=".sqlite3")
os.close(_fd)
os.environ["BOT_DB_PATH"] = _DB

import bot  # noqa: E402

STUDENT = 670072
OTHER = 670073
ADMIN = 990072
CHAT = 777672

T1 = "harisqzaaaaaaaaaa"
T2 = "harisqzbbbbbbbbbb"
T3 = "harisqzcccccccccc"
TARGET = ("https://target.test/search"
          "?q=hello&page=2")


def clean_requests():
    with bot.db() as c:
        c.execute("DELETE FROM scan_requests")


def row(url, ts="20200101000000"):
    return {"url": url, "ts": ts,
            "status": "200",
            "mime": "text/html"}


WAYBACK = ([
    row("https://example.com/search?q=hello&lang=en"),
    row("https://example.com/go?url=https://x.test/&next=/home"),
    row("https://example.com/view?page=tpl&file=a.txt&id=5"),
    row("https://example.com/api?access_token=zzz&debug=1&callback=cb"),
    row("https://example.com/plain"),
], False)

COMMONCRAWL = ([
    row("https://example.com/fetch?src=http://a&feed=rss",
        "20210101000000"),
    row("https://example.com/item?ID=9&Mode=Edit&zzz=1",
        "20210101000000"),
    row("https://example.com/go?url=https://x.test/&next=/home",
        "20210101000000"),
], False)


class TestClassify(unittest.TestCase):

    def test_family_table(self):
        cases = {
            "url": "redirect",
            "next": "redirect",
            "Return_URL": "redirect",
            "redirect-uri": "redirect",
            "continue": "redirect",
            "file": "filepath",
            "page": "filepath",
            "template": "filepath",
            "include": "filepath",
            "id": "objectid",
            "ID": "objectid",
            "user_id": "objectid",
            "account": "objectid",
            "order": "objectid",
            "src": "remotefetch",
            "feed": "remotefetch",
            "proxy": "remotefetch",
            "debug": "debug",
            "Mode": "debug",
            "token": "tokenauth",
            "access_token": "tokenauth",
            "APIKEY": "tokenauth",
            "session": "tokenauth",
            "q": "other",
            "lang": "other",
            "zzz": "other",
            "": "other",
        }
        for name, family in cases.items():
            self.assertEqual(
                bot.params_classify(name),
                family, name)


class TestParamsCensus(unittest.TestCase):

    def setUp(self):
        self.merged = bot.arch_merge(
            "example.com", WAYBACK,
            COMMONCRAWL)
        self.census = bot.params_census(
            self.merged["urls"])

    def test_hand_computed_totals(self):
        c = self.census
        self.assertEqual(c["sampled"], 7)
        self.assertEqual(c["with_params"], 6)
        self.assertEqual(c["distinct"], 14)

    def test_hand_computed_families(self):
        fam = self.census["families"]
        expect = {
            "redirect": (3, 3),
            "filepath": (2, 2),
            "objectid": (1, 2),
            "remotefetch": (2, 2),
            "debug": (2, 2),
            "tokenauth": (1, 1),
            "other": (3, 3),
        }
        for key, (distinct, occ) in \
                expect.items():
            self.assertEqual(
                fam[key]["distinct"], distinct,
                key)
            self.assertEqual(
                fam[key]["occurrences"], occ,
                key)
        self.assertEqual(
            fam["objectid"]["names"],
            [("id", 2)])

    def test_card_contents(self):
        card = bot.params_card(
            "example.com",
            wayback_fetch=lambda d: WAYBACK,
            cc_fetch=lambda d: COMMONCRAWL)
        self.assertIn("حارس البارامترات", card)
        self.assertIn("7 رابطاً", card)
        for key in bot._PARAMS_FAMILY_ORDER:
            self.assertIn(
                bot._PARAMS_FAMILIES[key][0],
                card)
        self.assertGreaterEqual(
            card.count("ما الذي يفحصه الباحث"),
            6)
        self.assertIn("لم يُلمَس الموقع الحي",
                      card)

    def test_both_sources_failed(self):
        card = bot.params_card(
            "example.com",
            wayback_fetch=lambda d: None,
            cc_fetch=lambda d: None)
        self.assertIn("تعذّر فهرسا الأرشيف",
                      card)

    def test_one_source_failed_declared(self):
        card = bot.params_card(
            "example.com",
            wayback_fetch=lambda d: WAYBACK,
            cc_fetch=lambda d: None)
        self.assertIn("Common Crawl", card)
        self.assertIn("تعذّر", card)
        self.assertIn("5 رابطاً", card)

    def test_invalid_domain(self):
        card = bot.params_card("not a domain")
        self.assertTrue(card.startswith("❌"))


def fixture_fetch(url):
    pairs = urllib.parse.parse_qsl(
        urllib.parse.urlsplit(url).query)
    values = dict(pairs)
    if values.get("harisqzprobe") == T2:
        body = ('<html><body><a href="/x?ref='
                + T2 + '">go</a></body></html>')
    elif values.get("q") == T3 + '"':
        body = ("<html><body>You searched "
                "for " + T3 +
                "&quot; done</body></html>")
    elif values.get("q") == T1:
        body = ("<html><body>Results for "
                + T1 + "</body></html>")
    else:
        body = "<html><body>none</body></html>"
    return {"status": 200, "body": body,
            "final_url": url}


def seq_tokens(*toks):
    it = iter(toks)
    return lambda: next(it)


class TestCanaryCollect(unittest.TestCase):

    def test_three_probes_fixture(self):
        res = bot.canary_collect(
            TARGET, fetch=fixture_fetch,
            token_fn=seq_tokens(T1, T2, T3))
        self.assertTrue(res["ok"])
        self.assertEqual(res["first_param"],
                         "q")
        probes = {p["kind"]: p
                  for p in res["probes"]}
        self.assertTrue(
            probes["replace"]["reflected"])
        self.assertEqual(
            probes["replace"]["context"],
            "text")
        self.assertTrue(
            probes["extra"]["reflected"])
        self.assertEqual(
            probes["extra"]["context"],
            "attribute")
        self.assertTrue(
            probes["encoding"]["reflected"])
        self.assertEqual(
            probes["encoding"]["quote"],
            "encoded")
        self.assertIn("page=2",
                      probes["replace"]["url"])
        self.assertIn("q=hello",
                      probes["extra"]["url"])
        self.assertIn("harisqzprobe=" + T2,
                      probes["extra"]["url"])

    def _collect_with_body(self, body):
        def fetch(url):
            return {"status": 200,
                    "body": body,
                    "final_url": url}
        res = bot.canary_collect(
            TARGET, fetch=fetch,
            token_fn=seq_tokens(T1, T2, T3))
        return {p["kind"]: p
                for p in res["probes"]}

    def test_contexts(self):
        p = self._collect_with_body(
            '<script>var q="' + T1 +
            '";</script>')
        self.assertEqual(
            p["replace"]["context"], "script")
        p = self._collect_with_body(
            "<!-- " + T1 + " -->")
        self.assertEqual(
            p["replace"]["context"],
            "comment")
        p = self._collect_with_body(
            "<div " + T1 + ">x</div>")
        self.assertEqual(
            p["replace"]["context"], "tag")
        p = self._collect_with_body(
            "<p>hi</p>")
        self.assertFalse(any(
            x["reflected"] for x in p.values()))

    def test_quote_verdicts(self):
        p = self._collect_with_body(
            "<p>" + T3 + '"</p>')
        self.assertEqual(
            p["encoding"]["quote"], "raw")
        p = self._collect_with_body(
            "<p>" + T3 + "</p>")
        self.assertEqual(
            p["encoding"]["quote"],
            "dropped")
        p = self._collect_with_body(
            "<p>nothing</p>")
        self.assertEqual(
            p["encoding"]["quote"], "absent")
        self.assertFalse(
            p["encoding"]["reflected"])

    def test_fetch_failure_per_probe(self):
        def boom(url):
            raise OSError("down")
        res = bot.canary_collect(
            TARGET, fetch=boom,
            token_fn=seq_tokens(T1, T2, T3))
        self.assertTrue(res["ok"])
        self.assertTrue(all(
            not p["ok"] for p in res["probes"]))

    def test_token_uniqueness(self):
        toks = {bot._canary_token()
                for _ in range(50)}
        self.assertEqual(len(toks), 50)
        for t in toks:
            self.assertTrue(
                t.startswith("harisqz"))
            self.assertEqual(len(t), 17)

    def test_validation(self):
        for bad in (
                "https://target.test/search",
                "https://127.0.0.1/s?q=1",
                "https://user:pw@target.test/s?q=1",
                "ftp://target.test/s?q=1",
                "not a url"):
            with self.assertRaises(
                    ValueError, msg=bad):
                bot._canary_validate_url(bad)
        url, first, _pairs = \
            bot._canary_validate_url(TARGET)
        self.assertEqual(first, "q")
        self.assertEqual(url, TARGET)


class CountingFetch:
    """Wraps the fixture fetcher and counts
    every call — the gate tests assert the
    count stays 0 until approval."""

    def __init__(self):
        self.calls = []

    def __call__(self, url):
        self.calls.append(url)
        return fixture_fetch(url)


class HandlerBase(unittest.TestCase):

    def setUp(self):
        clean_requests()
        bot.STATE.clear()
        self._admin = bot.ADMIN_ID
        bot.ADMIN_ID = ADMIN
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

    def tearDown(self):
        bot.send = self._send
        bot.send_long = self._send_long
        bot.ADMIN_ID = self._admin
        bot.STATE.clear()
        clean_requests()

    def msg(self, text, uid=STUDENT):
        return {"chat": {"id": CHAT},
                "from": {"id": uid},
                "text": text}

    def cb(self, data, uid=STUDENT, chat=None):
        with mock.patch.object(
                bot, "tg", lambda *a, **k: {}):
            bot.handle_callback({
                "id": "cbx", "data": data,
                "from": {"id": uid},
                "message": {"chat": {
                    "id": chat or CHAT}}})

    def texts(self, cid=None):
        return [t for c, t, _m in self.sent
                if cid is None or c == cid]


class TestParamsHandlers(HandlerBase):

    def test_one_shot_and_two_step(self):
        with mock.patch.object(
                bot, "_arch_fetch_wayback",
                lambda d: WAYBACK), \
                mock.patch.object(
                    bot,
                    "_arch_fetch_commoncrawl",
                    lambda d: COMMONCRAWL):
            bot.handle_message(self.msg(
                "/params example.com"))
            self.assertTrue(any(
                "حارس البارامترات" in t
                for t in self.texts()))
            self.sent.clear()
            bot.handle_message(self.msg(
                "/params"))
            self.assertEqual(
                bot.STATE[CHAT]["step"],
                "params_await_domain")
            bot.handle_message(self.msg(
                "example.com"))
            self.assertTrue(any(
                "14" in t
                for t in self.texts()))
            self.assertNotIn(CHAT, bot.STATE)

    def test_menu_button(self):
        self.cb("params_card")
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "params_await_domain")
        self.assertTrue(any(
            "حارس البارامترات" in t
            for t in self.texts()))


class TestCanaryGate(HandlerBase):

    def setUp(self):
        super().setUp()
        self.fetch = CountingFetch()
        self._fetch = bot._secrets_fetch
        bot._secrets_fetch = self.fetch
        self._tokens = bot._canary_token
        bot._canary_token = seq_tokens(
            T1, T2, T3)

    def tearDown(self):
        bot._secrets_fetch = self._fetch
        bot._canary_token = self._tokens
        super().tearDown()

    def _drive_to_pending(self):
        bot.handle_message(self.msg("/canary"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "canary_await_url")
        bot.handle_message(self.msg(TARGET))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "canary_await_ref")
        bot.handle_message(self.msg(
            "تصريح بحث موقّع من منظمتي"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "canary_await_proof")
        bot.handle_message(self.msg("تخطي"))
        self.assertNotIn(CHAT, bot.STATE)
        rows = bot.list_requests(STUDENT)
        self.assertEqual(len(rows), 1)
        return rows[0]

    def test_no_fetch_before_approval(self):
        req = self._drive_to_pending()
        self.assertEqual(req["kind"],
                         "canary")
        self.assertEqual(req["status"],
                         "pending")
        self.assertEqual(req["ip"], TARGET)
        self.assertEqual(self.fetch.calls, [])
        # the admin was notified with the
        # approve/reject keyboard:
        admin = [(t, m) for c, t, m in
                 self.sent if c == ADMIN]
        self.assertTrue(admin)
        datas = [b["callback_data"]
                 for _t, m in admin if m
                 for row in
                 m["inline_keyboard"]
                 for b in row]
        self.assertIn(f"approve:{req['id']}",
                      datas)
        self.assertIn(f"reject:{req['id']}",
                      datas)
        self.assertTrue(any(
            "مقياس انعكاس بالقناري" in t
            for t, _m in admin))

    def test_non_admin_cannot_approve(self):
        req = self._drive_to_pending()
        self.cb(f"approve:{req['id']}",
                uid=OTHER)
        self.assertEqual(self.fetch.calls, [])
        self.assertEqual(
            bot.get_request(
                req["id"])["status"],
            "pending")
        self.assertTrue(any(
            "للأدمن فقط" in t
            for t in self.texts()))

    def test_approval_runs_and_delivers(self):
        req = self._drive_to_pending()
        self.sent.clear()
        self.cb(f"approve:{req['id']}",
                uid=ADMIN, chat=ADMIN)
        self.assertEqual(
            len(self.fetch.calls), 3)
        done = bot.get_request(req["id"])
        self.assertEqual(done["status"],
                         "completed")
        delivered = self.texts(STUDENT)
        self.assertTrue(any(
            "مقياس الانعكاس بالقناري" in t
            for t in delivered))
        card = [t for t in delivered
                if "مقياس الانعكاس" in t][0]
        self.assertIn(
            "انعكاسٌ وحده ليس ثغرة", card)
        self.assertIn(T1, card)
        self.assertIn("داخل سمة وسم", card)
        # the admin got the completion note:
        self.assertTrue(any(
            "اكتمل فحص" in t
            for t in self.texts(ADMIN)))

    def test_reject_fetches_nothing(self):
        req = self._drive_to_pending()
        self.sent.clear()
        self.cb(f"reject:{req['id']}",
                uid=ADMIN, chat=ADMIN)
        self.assertEqual(self.fetch.calls, [])
        self.assertEqual(
            bot.get_request(
                req["id"])["status"],
            "rejected")
        self.assertTrue(any(
            "تم رفض طلب" in t
            for t in self.texts(STUDENT)))

    def test_one_shot_command_and_button(self):
        bot.handle_message(self.msg(
            "/canary " + TARGET))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "canary_await_ref")
        bot.STATE.clear()
        self.sent.clear()
        bot.handle_message(self.msg(
            "/canary https://target.test/nope"))
        self.assertTrue(any(
            t.startswith("❌")
            for t in self.texts()))
        self.assertNotIn(CHAT, bot.STATE)
        self.cb("canary_card")
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "canary_await_url")
        self.assertEqual(self.fetch.calls, [])

    def test_invalid_url_in_flow(self):
        bot.handle_message(self.msg("/canary"))
        self.sent.clear()
        bot.handle_message(self.msg(
            "https://target.test/search"))
        self.assertTrue(any(
            "بلا أي بارامتر" in t
            for t in self.texts()))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "canary_await_url")
        self.assertEqual(self.fetch.calls, [])

    def test_report_format_standing_line(self):
        res = bot.canary_collect(
            TARGET, fetch=fixture_fetch,
            token_fn=seq_tokens(T1, T2, T3))
        req = {"id": "abcdef0123456789",
               "ip": TARGET,
               "auth_ref": "مرجع تجريبي"}
        card = bot.format_canary_report(
            req, res)
        self.assertIn(
            "انعكاسٌ وحده ليس ثغرة — "
            "السياق والترميز هما الحكم", card)
        self.assertIn("رُمّزت", card)
        for tok in (T1, T2, T3):
            self.assertIn(tok, card)


class TestVersionCatalogKeyboard(
        unittest.TestCase):

    def test_version_catalog_keyboard(self):
        self.assertEqual(bot.BOT_VERSION,
                         "v12.103")
        self.assertIn(
            "(66) حارس البارامترات",
            bot.CATALOG_NOTE)
        flat = str(bot.MAIN_KB)
        self.assertIn("params_card", flat)
        self.assertIn("canary_card", flat)
        self.assertIn("حارس البارامترات",
                      flat)
        self.assertIn("مقياس الانعكاس",
                      flat)


if __name__ == "__main__":
    unittest.main()
