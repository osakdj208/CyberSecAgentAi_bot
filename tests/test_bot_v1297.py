"""Tests for bot v12.97 — «🔍 ثلاثي
التحليل العميق العلني» (/cspdeep +
/errcensus + /uploadcensus), stage G5c
of the mega list.

All three tools are standalone and run
over public responses only, with stubbed
fetchers everywhere:

  * /cspdeep — a strict policy grades to
    exactly the ✅/🔵 notes; a lax policy
    grades to the exact 🟠 set; the
    fallback resolution fires from
    default-src and is labelled as such;
    Report-Only is distinguished as a
    monitoring mode; a missing header is
    the honest «لا ترويسة CSP» card.
  * /errcensus — a Django-debug 404 body
    and a PHP-fatal root body hit their
    families exactly; clean bodies print
    the honest line; a per-page fetch
    failure is declared for that page.
  * /uploadcensus — a crawl stub with one
    file-input form (plus an action-less
    one) yields the exact hits; archive
    patterns count exactly under the
    published boundary rule; both legs
    failing is declared per leg.

Plus handler flows for all three
commands and a zero-storage spy over
all three cards.
"""
import os
import sys
import tempfile
import unittest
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

USER = 670197
CHAT = 777197
DOMAIN = "example.com"


# ------------------------------------------------ shared stubs

def tech_fetch_from(table, default=None):
    """A _tech_fetch-shaped stub keyed by
    URL; a value that is an Exception is
    raised."""
    def fetch(url):
        if url in table:
            value = table[url]
        elif default is not None:
            value = default
        else:
            raise RuntimeError(
                "unstubbed URL: " + url)
        if isinstance(value, Exception):
            raise value
        return value
    return fetch


def page(status, headers=None, body=""):
    return {"status": status,
            "headers": headers or {},
            "body": body,
            "final_url": "",
            "cookies": "",
            "cookie_names": [],
            "truncated": False}


# ------------------------------------------------ /cspdeep

STRICT_CSP = (
    "default-src 'none'; "
    "script-src 'self' 'nonce-abc123'; "
    "object-src 'none'; base-uri 'self'; "
    "frame-ancestors 'none'; report-to csp")

LAX_CSP = (
    "default-src * 'unsafe-inline' "
    "'unsafe-eval' data:")


class CspParseTest(unittest.TestCase):

    def test_parse_keeps_order_and_first(self):
        parsed = bot.cspdeep_parse_policy(
            "default-src 'none'; "
            "script-src 'self'; "
            "script-src 'evil'; img-src data:")
        self.assertEqual(
            list(parsed),
            ["default-src", "script-src",
             "img-src"])
        self.assertEqual(
            parsed["script-src"], ["'self'"])

    def test_effective_fallback(self):
        parsed = bot.cspdeep_parse_policy(
            "default-src 'self'")
        values, source = bot._cspdeep_effective(
            parsed, "script-src")
        self.assertEqual(values, ["'self'"])
        self.assertEqual(source, "default-src")
        values, source = bot._cspdeep_effective(
            parsed, "object-src")
        self.assertEqual(source, "default-src")

    def test_no_fallback_for_ancestors(self):
        # frame-ancestors and base-uri define
        # no fallback in the spec: default-src
        # must NOT lend them a value
        parsed = bot.cspdeep_parse_policy(
            "default-src 'none'")
        self.assertEqual(
            bot._cspdeep_effective(
                parsed, "frame-ancestors"),
            (None, None))
        self.assertEqual(
            bot._cspdeep_effective(
                parsed, "base-uri"),
            (None, None))


class CspAnalyzeTest(unittest.TestCase):

    def test_strict_policy_exact_notes(self):
        verdicts = bot.cspdeep_analyze(
            STRICT_CSP)
        self.assertEqual(len(verdicts), 2)
        self.assertTrue(
            verdicts[0].startswith("✅"))
        self.assertIn("nonce", verdicts[0])
        self.assertTrue(
            verdicts[1].startswith("🔵"))
        self.assertIn("تقارير الانتهاك",
                      verdicts[1])

    def test_lax_policy_exact_set(self):
        verdicts = bot.cspdeep_analyze(LAX_CSP)
        self.assertEqual(len(verdicts), 7)
        self.assertTrue(verdicts[0].startswith(
            "🟠"))
        self.assertIn("'unsafe-inline'",
                      verdicts[0])
        self.assertIn("(من default-src)",
                      verdicts[0])
        self.assertIn("'unsafe-eval'",
                      verdicts[1])
        self.assertIn("(*)", verdicts[2])
        self.assertTrue(verdicts[3].startswith(
            "🟡"))
        self.assertIn("data:", verdicts[3])
        self.assertIn("object-src",
                      verdicts[4])
        self.assertIn("(من default-src)",
                      verdicts[4])
        self.assertIn("base-uri", verdicts[5])
        self.assertTrue(verdicts[6].startswith(
            "🔵"))
        self.assertIn("frame-ancestors",
                      verdicts[6])

    def test_object_src_none_is_quiet(self):
        verdicts = bot.cspdeep_analyze(
            "object-src 'none'; base-uri 'self';"
            " frame-ancestors 'self';"
            " script-src 'self'")
        self.assertEqual(verdicts, [])


class CspCardTest(unittest.TestCase):

    def test_card_strict(self):
        fetch = tech_fetch_from({
            "https://example.com/": page(
                200, {"content-security-policy":
                      STRICT_CSP})})
        card = bot.cspdeep_card_lookup(
            DOMAIN, fetch=fetch)
        self.assertIn("🧿 تحليل CSP العميق",
                      card)
        self.assertIn("السياسة المفروضة", card)
        self.assertIn("✅", card)
        self.assertNotIn("🟠", card)

    def test_card_report_only_distinguished(self):
        fetch = tech_fetch_from({
            "https://example.com/": page(
                200,
                {"content-security-policy-"
                 "report-only":
                 "default-src 'none'"})})
        card = bot.cspdeep_card_lookup(
            DOMAIN, fetch=fetch)
        self.assertIn("لا سياسة مفروضة", card)
        self.assertIn("وضع مراقبة — لا يمنع "
                      "شيئاً", card)

    def test_card_no_csp(self):
        fetch = tech_fetch_from({
            "https://example.com/": page(200)})
        card = bot.cspdeep_card_lookup(
            DOMAIN, fetch=fetch)
        self.assertIn("لا ترويسة CSP", card)

    def test_card_fetch_failure(self):
        fetch = tech_fetch_from({
            "https://example.com/":
                RuntimeError("boom")})
        card = bot.cspdeep_card_lookup(
            DOMAIN, fetch=fetch)
        self.assertIn("تعذّر جلب الصفحة "
                      "الرئيسية", card)
        self.assertIn("boom", card)

    def test_card_garbage_target(self):
        card = bot.cspdeep_card_lookup("!!!")
        self.assertTrue(card.startswith("❌"))


# ------------------------------------------------ /errcensus

DJANGO_404 = (
    "<html><title>DisallowedHost at /x"
    "</title><body>You're seeing this error "
    "because you have DEBUG = True in your "
    "Django settings file. Django Version: "
    "4.2</body></html>")

PHP_ROOT = (
    "<html><body>Fatal error: Uncaught "
    "Error: Call to undefined function foo() "
    "in /var/www/html/index.php on line 12"
    "</body></html>")

CLEAN = "<html><body>Welcome home.</body></html>"


class ErrScanTest(unittest.TestCase):

    def test_django_debug_hit(self):
        hits = bot.errcensus_scan(DJANGO_404)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["family"],
                         "صفحة تصحيح Django")
        self.assertEqual(hits[0]["level"], "🔴")
        self.assertTrue(hits[0]["debug"])
        self.assertIn("DEBUG = True",
                      hits[0]["excerpt"])
        self.assertLessEqual(
            len(hits[0]["excerpt"]), 100)

    def test_php_fatal_hit(self):
        hits = bot.errcensus_scan(PHP_ROOT)
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["family"],
                         "خطأ PHP فادح")
        self.assertEqual(hits[0]["level"], "🟠")

    def test_clean_body_no_hits(self):
        self.assertEqual(
            bot.errcensus_scan(CLEAN), [])

    def test_one_hit_per_family(self):
        body = ("Fatal error: one. "
                "Fatal error: two. "
                "Parse error: three.")
        hits = bot.errcensus_scan(body)
        self.assertEqual(len(hits), 1)


class ErrCardTest(unittest.TestCase):

    def _fetch(self, root_body, err_body):
        return tech_fetch_from({
            "https://example.com/":
                page(200, body=root_body),
            "https://example.com/zzzzzzzzzzzz":
                page(404, body=err_body)})

    def test_card_finds_both_families(self):
        card = bot.errcensus_card_lookup(
            DOMAIN,
            fetch=self._fetch(PHP_ROOT,
                              DJANGO_404),
            token="zzzzzzzzzzzz")
        self.assertIn("خطأ PHP فادح", card)
        self.assertIn("صفحة تصحيح Django", card)
        self.assertIn("صفحة تصحيح فاضحة", card)
        self.assertIn("المجموع: 2 توقيعاً",
                      card)

    def test_card_clean(self):
        card = bot.errcensus_card_lookup(
            DOMAIN,
            fetch=self._fetch(CLEAN, CLEAN),
            token="zzzzzzzzzzzz")
        self.assertIn(
            "لا توقيعات أخطاء فاضحة في "
            "الصفحتين", card)

    def test_card_page_failure_declared(self):
        fetch = tech_fetch_from({
            "https://example.com/":
                page(200, body=CLEAN),
            "https://example.com/zzzzzzzzzzzz":
                RuntimeError("timeout")})
        card = bot.errcensus_card_lookup(
            DOMAIN, fetch=fetch,
            token="zzzzzzzzzzzz")
        self.assertIn("تعذّر جلبها", card)
        self.assertNotIn(
            "لا توقيعات أخطاء فاضحة في "
            "الصفحتين", card)

    def test_card_garbage_target(self):
        card = bot.errcensus_card_lookup("!!!")
        self.assertTrue(card.startswith("❌"))


# ------------------------------------------------ /uploadcensus

HOME = (
    '<html><body>'
    '<a href="/upload-page">up</a>'
    '<a href="/plain">plain</a>'
    '</body></html>')

UPLOAD_PAGE = (
    '<html><body>'
    '<form action="/do-upload" method="post" '
    'enctype="multipart/form-data">'
    '<input type="file" name="f">'
    '<input type="submit"></form>'
    '</body></html>')

PLAIN_PAGE = (
    '<html><body>'
    '<form action="/search">'
    '<input type="text" name="q"></form>'
    '<form><input type="file" name="g"></form>'
    '</body></html>')


def crawl_resp(status, body="", ctype="text/html"):
    return {"status": status,
            "content_type": ctype,
            "body": body, "location": None}


def crawl_fetch_from(table):
    def fetch(url):
        if url in table:
            value = table[url]
            if isinstance(value, Exception):
                raise value
            return value
        raise RuntimeError("unstubbed: " + url)
    return fetch


CRAWL_WORLD = {
    "https://example.com/robots.txt":
        crawl_resp(404, "nope", "text/plain"),
    "https://example.com/":
        crawl_resp(200, HOME),
    "https://example.com/upload-page":
        crawl_resp(200, UPLOAD_PAGE),
    "https://example.com/plain":
        crawl_resp(200, PLAIN_PAGE),
}


def arch_row(url):
    return {"url": url, "ts": "20200101000000",
            "status": "200", "mime": "text/html"}


ARCH_ROWS = [
    arch_row("https://example.com/upload"),
    arch_row("https://example.com/uploads/"
             "avatar.png"),
    arch_row("https://example.com/api/"
             "upload/chunk"),
    arch_row("https://example.com/about"),
    arch_row("https://sub.example.com/"
             "import/data"),
    arch_row("https://example.com/uploadx"),
]


class UploadFormParserTest(unittest.TestCase):

    def test_file_input_detected(self):
        forms = bot._uc_parse_forms(UPLOAD_PAGE)
        self.assertEqual(len(forms), 1)
        self.assertTrue(forms[0]["has_file"])
        self.assertEqual(forms[0]["action"],
                         "/do-upload")

    def test_text_only_form_not_flagged(self):
        forms = bot._uc_parse_forms(PLAIN_PAGE)
        self.assertEqual(len(forms), 2)
        self.assertFalse(forms[0]["has_file"])
        self.assertTrue(forms[1]["has_file"])
        self.assertEqual(forms[1]["action"], "")

    def test_action_display(self):
        self.assertEqual(
            bot._uc_action_display(
                "https://example.com/plain", ""),
            "example.com/plain")
        self.assertEqual(
            bot._uc_action_display(
                "https://example.com/a/b",
                "/do-upload"),
            "example.com/do-upload")
        self.assertEqual(
            bot._uc_action_display(
                "https://example.com/a/b",
                "submit"),
            "example.com/a/submit")


class UploadCrawlTest(unittest.TestCase):

    def test_crawl_hits_exact(self):
        res = bot.uploadcensus_crawl(
            DOMAIN,
            fetch=crawl_fetch_from(CRAWL_WORLD),
            sleep_fn=lambda _s: None)
        self.assertEqual(res["state"], "ok")
        self.assertEqual(res["attempted"], 3)
        self.assertEqual(res["fetched_ok"], 3)
        self.assertEqual(
            res["hits"],
            [{"page": "https://example.com/"
                      "upload-page",
              "action": "example.com/do-upload"},
             {"page": "https://example.com/plain",
              "action": "example.com/plain"}])

    def test_crawl_all_fail(self):
        def fetch(url):
            raise RuntimeError("down")
        res = bot.uploadcensus_crawl(
            DOMAIN, fetch=fetch,
            sleep_fn=lambda _s: None)
        self.assertEqual(res["state"], "failed")
        self.assertEqual(res["hits"], [])


class UploadArchiveTest(unittest.TestCase):

    def test_pattern_counts_exact(self):
        leg = bot.uploadcensus_archive_leg(
            DOMAIN,
            wayback_fetch=lambda d: (ARCH_ROWS,
                                     False),
            cc_fetch=lambda d: None)
        self.assertEqual(leg["state"], "partial")
        self.assertEqual(leg["total_urls"], 6)
        self.assertEqual(
            leg["counts"],
            {"/upload": 2, "/uploads": 1,
             "/api/upload": 1, "/import": 1})
        self.assertEqual(
            leg["examples"]["/import"],
            ["sub.example.com/import/data"])
        self.assertEqual(
            leg["examples"]["/upload"],
            ["/api/upload/chunk", "/upload"])

    def test_both_indexes_fail(self):
        leg = bot.uploadcensus_archive_leg(
            DOMAIN,
            wayback_fetch=lambda d: None,
            cc_fetch=lambda d: None)
        self.assertEqual(leg["state"], "failed")

    def test_boundary_rule(self):
        self.assertTrue(bot._uc_path_matches(
            "/uploads/a.png", "/uploads"))
        self.assertFalse(bot._uc_path_matches(
            "/uploads/a.png", "/upload"))
        self.assertFalse(bot._uc_path_matches(
            "/uploadx", "/upload"))
        self.assertTrue(bot._uc_path_matches(
            "/foo/upload-file", "/upload"))
        self.assertTrue(bot._uc_path_matches(
            "/api/upload", "/api/upload"))
        self.assertFalse(bot._uc_path_matches(
            "/someupload/x", "/upload"))


class UploadCardTest(unittest.TestCase):

    def _card(self, **over):
        kwargs = {
            "fetch": crawl_fetch_from(
                CRAWL_WORLD),
            "sleep_fn": lambda _s: None,
            "wayback_fetch":
                lambda d: (ARCH_ROWS, False),
            "cc_fetch": lambda d: None}
        kwargs.update(over)
        return bot.uploadcensus_card_lookup(
            DOMAIN, **kwargs)

    def test_card_full(self):
        card = self._card()
        self.assertIn("📤 تعداد سطح الرفع", card)
        self.assertIn("example.com/do-upload",
                      card)
        self.assertIn("ليس عيباً بذاته", card)
        self.assertIn("التعداد جزئي", card)
        self.assertIn("/api/upload:", card)
        self.assertIn("1 مساراً", card)

    def test_card_both_legs_fail(self):
        def fetch(url):
            raise RuntimeError("down")
        card = self._card(
            fetch=fetch,
            wayback_fetch=lambda d: None)
        self.assertIn("تعذّر الزحف", card)
        self.assertIn("تعذّر الوصول إلى "
                      "فهرسَي الأرشيف", card)

    def test_card_garbage_target(self):
        card = bot.uploadcensus_card_lookup(
            "!!!")
        self.assertTrue(card.startswith("❌"))


# ------------------------------------------------ privacy

class _SpyConn:

    def __init__(self, real, log):
        self._real = real
        self._log = log

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return self._real.__exit__(*exc)

    def execute(self, sql, params=()):
        self._log.append(sql)
        return self._real.execute(sql, params)


class PrivacyTest(unittest.TestCase):

    def test_cards_touch_no_storage(self):
        log = []
        real_db = bot.db

        def spy_db(*a, **k):
            return _SpyConn(real_db(*a, **k), log)

        with mock.patch.object(bot, "db", spy_db):
            bot.cspdeep_card_lookup(
                DOMAIN,
                fetch=tech_fetch_from({
                    "https://example.com/": page(
                        200,
                        {"content-security-policy":
                         STRICT_CSP})}))
            bot.errcensus_card_lookup(
                DOMAIN,
                fetch=tech_fetch_from({
                    "https://example.com/":
                        page(200, body=CLEAN),
                    "https://example.com/"
                    "zzzzzzzzzzzz":
                        page(404, body=CLEAN)}),
                token="zzzzzzzzzzzz")
            bot.uploadcensus_card_lookup(
                DOMAIN,
                fetch=crawl_fetch_from(
                    CRAWL_WORLD),
                sleep_fn=lambda _s: None,
                wayback_fetch=lambda d: (
                    ARCH_ROWS, False),
                cc_fetch=lambda d: None)
        self.assertEqual(log, [])


# ------------------------------------------------ handler flows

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
        patches = [
            mock.patch.object(
                bot, "_tech_fetch",
                tech_fetch_from({
                    "https://example.com/": page(
                        200,
                        {"content-security-policy":
                         STRICT_CSP},
                        body=CLEAN),
                    "https://example.com/"
                    "zzzzzzzzzzzz":
                        page(404, body=CLEAN)},
                    default=page(404, body=CLEAN))),
            mock.patch.object(
                bot, "_crawl_fetch",
                crawl_fetch_from(CRAWL_WORLD)),
            mock.patch.object(
                bot, "_arch_fetch_wayback",
                lambda d: (ARCH_ROWS, False)),
            mock.patch.object(
                bot, "_arch_fetch_commoncrawl",
                lambda d: None),
            mock.patch.object(
                bot, "_err_token",
                lambda: "zzzzzzzzzzzz"),
        ]
        for patch in patches:
            patch.start()
        self._patches = patches

    def tearDown(self):
        bot.send = self._send
        bot.send_long = self._send_long
        for patch in self._patches:
            patch.stop()
        bot.STATE.clear()

    def msg(self, text):
        return {"chat": {"id": CHAT},
                "from": {"id": USER},
                "text": text}

    def cb(self, data):
        with mock.patch.object(
                bot, "tg", lambda *a, **k: {}):
            bot.handle_callback({
                "id": "cbx", "data": data,
                "from": {"id": USER},
                "message": {
                    "chat": {"id": CHAT}}})

    def texts(self):
        return [t for _c, t, _m in self.sent]

    # -- cspdeep
    def test_csp_bare_opens_step(self):
        bot.handle_message(self.msg("/cspdeep"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "cspdeep_await_target")

    def test_csp_step_flow(self):
        bot.handle_message(self.msg("/cspdeep"))
        bot.handle_message(
            self.msg("example.com"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "تحليل CSP العميق" in t
            for t in self.texts()))

    def test_csp_one_shot(self):
        bot.handle_message(
            self.msg("/cspdeep example.com"))
        self.assertTrue(any(
            "السياسة المفروضة" in t
            for t in self.texts()))

    def test_csp_callback(self):
        self.cb("cspdeep_card")
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "cspdeep_await_target")

    def test_csp_garbage(self):
        bot.handle_message(
            self.msg("/cspdeep !!!"))
        self.assertTrue(any(
            t.startswith("❌")
            for t in self.texts()))

    # -- errcensus
    def test_err_bare_opens_step(self):
        bot.handle_message(
            self.msg("/errcensus"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "errcensus_await_target")

    def test_err_step_flow(self):
        bot.handle_message(
            self.msg("/errcensus"))
        bot.handle_message(
            self.msg("example.com"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "تعداد صفحات الخطأ" in t
            for t in self.texts()))

    def test_err_one_shot(self):
        bot.handle_message(
            self.msg("/errcensus example.com"))
        self.assertTrue(any(
            "لا توقيعات أخطاء فاضحة في "
            "الصفحتين" in t
            for t in self.texts()))

    def test_err_callback(self):
        self.cb("errcensus_card")
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "errcensus_await_target")

    # -- uploadcensus
    def test_uc_bare_opens_step(self):
        bot.handle_message(
            self.msg("/uploadcensus"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "uploadcensus_await_target")

    def test_uc_step_flow(self):
        bot.handle_message(
            self.msg("/uploadcensus"))
        bot.handle_message(
            self.msg("example.com"))
        self.assertNotIn(CHAT, bot.STATE)
        self.assertTrue(any(
            "تعداد سطح الرفع" in t
            for t in self.texts()))

    def test_uc_one_shot(self):
        bot.handle_message(self.msg(
            "/uploadcensus example.com"))
        self.assertTrue(any(
            "example.com/do-upload" in t
            for t in self.texts()))

    def test_uc_callback(self):
        self.cb("uploadcensus_card")
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "uploadcensus_await_target")


# ------------------------------------------------ wiring

class WiringTest(unittest.TestCase):

    def test_version(self):
        self.assertEqual(bot.BOT_VERSION,
                         "v12.102")

    def test_catalog_items(self):
        self.assertIn("(97) تحليل CSP العميق",
                      bot.CATALOG_NOTE)
        self.assertIn("(98) تعداد صفحات الخطأ",
                      bot.CATALOG_NOTE)
        self.assertIn("(99) تعداد سطح الرفع",
                      bot.CATALOG_NOTE)

    def test_keyboard_buttons(self):
        flat = [item for row in
                bot.MAIN_KB["inline_keyboard"]
                for item in row]
        callbacks = {item["callback_data"]
                     for item in flat}
        self.assertIn("cspdeep_card", callbacks)
        self.assertIn("errcensus_card",
                      callbacks)
        self.assertIn("uploadcensus_card",
                      callbacks)

    def test_prompts_state_doctrine(self):
        for prompt in (bot.CSPDEEP_PROMPT,
                       bot.ERRCENSUS_PROMPT,
                       bot.UPLOADCENSUS_PROMPT):
            self.assertIn("لا يُخزَّن شيء",
                          prompt)


if __name__ == "__main__":
    unittest.main()
