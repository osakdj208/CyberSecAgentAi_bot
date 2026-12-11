"""Tests for bot v12.71 — «زاحف السطح
العلني» (/crawl), stage T3 of the students'
100-tool table queue.

A polite bounded walk of PUBLIC linked
pages only: GET, same host, hard caps,
robots.txt honored, nothing stored. The
mini-site fixture carries INDEPENDENTLY
hand-computed expectations (the same
numbers as fixture_proof.py in
scratch/v1271): 10 fetch attempts,
statuses 200x8/301x1/404x1, failures
HTTP 1 / robots 1 / cap 1, 15 discovered
URLs grouped 11/1/2/1, params page/q/x/y,
3 external hosts, and a never-requested
list (robots-blocked, depth-4, assets,
every external URL).
"""
import email.message
import os
import sys
import tempfile
import time
import unittest
import urllib.error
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

USER = 670002
CHAT = 777671

ROBOTS = ("User-agent: *\n"
          "Disallow: /private/\n"
          "Disallow: /tmp\n")


def page(body, status=200, ctype="text/html",
         location=None):
    return {"status": status,
            "content_type": ctype, "body": body,
            "location": location}


HOME = """<html><head>
<link href="/style.css" rel="stylesheet">
<script src="/static/main.js"></script>
<script src="https://cdn.other.test/lib.js">
</script></head><body>
<a href="/a">A</a>
<a href="/b?x=1&y=2">B</a>
<a href="https://site.test/a">A abs</a>
<a href="/private/secret">secret</a>
<a href="https://sub.site.test/ext">sub</a>
<a href="https://other.test/page">other</a>
<a href="/app.js">js anchor</a>
<a href="/api/users">api</a>
<a href="/missing">missing</a>
<a href="/old">old</a>
<a href="/deep1">deep</a>
<a href="#frag">frag</a>
<a href="mailto:a@b.c">mail</a>
</body></html>"""

PAGES = {
    "https://site.test/": page(HOME),
    "https://site.test/a": page(
        '<a href="/">home</a>'
        '<a href="/api/users">api</a>'
        '<script src="/static/main.js">'
        '</script>'),
    "https://site.test/b?x=1&y=2": page(
        '<a href="/search?q=hi&page=2">s</a>'
        '<a href="/b?y=2&x=1">self</a>'),
    "https://site.test/api/users": page(
        "{}", ctype="application/json"),
    "https://site.test/missing": page(
        "nope", status=404),
    "https://site.test/old": page(
        "", status=301, location="/a"),
    "https://site.test/deep1": page(
        '<a href="/deep2">d2</a>'),
    "https://site.test/deep2": page(
        '<a href="/deep3">d3</a>'),
    "https://site.test/deep3": page(
        '<a href="/deep4">d4</a>'),
    "https://site.test/search?page=2&q=hi":
        page("<html></html>"),
}

NEVER = ["https://site.test/private/secret",
         "https://site.test/deep4",
         "https://site.test/app.js",
         "https://site.test/static/main.js",
         "https://site.test/style.css",
         "https://sub.site.test/ext",
         "https://other.test/page",
         "https://cdn.other.test/lib.js"]


class Stub:
    def __init__(self, pages, robots=ROBOTS,
                 robots_status=200,
                 robots_raises=False):
        self.pages = pages
        self.robots = robots
        self.robots_status = robots_status
        self.robots_raises = robots_raises
        self.requested = []

    def __call__(self, url):
        self.requested.append(url)
        if url.endswith("/robots.txt"):
            if self.robots_raises:
                raise urllib.error.URLError(
                    "unreachable")
            return page(self.robots,
                        status=self.robots_status,
                        ctype="text/plain")
        if url in self.pages:
            return self.pages[url]
        return page("not here", status=404)


def collect(start, stub, **kw):
    kw.setdefault("sleep_fn", lambda s: None)
    kw.setdefault("now_fn", lambda: 0.0)
    return bot.crawl_collect(start, fetch=stub,
                             **kw)


class TestMiniSite(unittest.TestCase):

    def test_hand_computed_census(self):
        stub = Stub(PAGES)
        census = collect("https://site.test/",
                         stub)
        self.assertEqual(census["robots_state"],
                         "honored")
        self.assertEqual(census["robots_rules"], 2)
        self.assertEqual(census["attempted"], 10)
        self.assertEqual(census["statuses"],
                         {200: 8, 301: 1, 404: 1})
        self.assertEqual(
            (census["http_errors"],
             census["timeouts"],
             census["net_errors"],
             census["robots_blocked"],
             census["skipped_cap"]),
            (1, 0, 0, 1, 1))
        self.assertEqual(census["fetched_ok"], 9)
        self.assertEqual(
            census["discovered_total"], 15)
        groups = census["groups"]
        self.assertEqual(
            (len(groups["page"]),
             len(groups["api"]),
             len(groups["js"]),
             len(groups["static"])),
            (11, 1, 2, 1))
        self.assertEqual(
            census["params"],
            [("page", 1), ("q", 1), ("x", 1),
             ("y", 1)])
        self.assertEqual(census["params_total"], 4)
        self.assertEqual(
            census["external"],
            [("cdn.other.test", 1),
             ("other.test", 1),
             ("sub.site.test", 1)])
        self.assertFalse(census["partial_cap"])
        self.assertFalse(census["partial_budget"])

    def test_never_requested(self):
        stub = Stub(PAGES)
        collect("https://site.test/", stub)
        for url in NEVER:
            self.assertNotIn(url, stub.requested)
        # robots.txt was the very first request
        self.assertTrue(stub.requested[0]
                        .endswith("/robots.txt"))

    def test_politeness_delay(self):
        stub = Stub(PAGES)
        sleeps = []
        bot.crawl_collect(
            "https://site.test/", fetch=stub,
            sleep_fn=sleeps.append,
            now_fn=lambda: 0.0)
        self.assertEqual(
            sleeps, [bot._CRAWL_DELAY] * 9)

    def test_card_lines(self):
        card = bot.crawl_card(
            "https://site.test/",
            fetch=Stub(PAGES),
            sleep_fn=lambda s: None,
            now_fn=lambda: 0.0)
        self.assertIn("زاحف السطح العلني", card)
        self.assertIn("حتى 40 جلباً", card)
        self.assertIn("عمق 3", card)
        self.assertIn("قُرئ واحتُرم", card)
        self.assertIn("15 رابطاً فريداً", card)
        self.assertIn("حجبها robots 1", card)
        self.assertIn("200×8", card)
        self.assertIn("/apimap", card)
        self.assertIn("لا يُخزَّن شيء", card)
        self.assertNotIn("نتائج جزئية", card)


class TestBounds(unittest.TestCase):

    def test_page_cap(self):
        links = "".join(
            f'<a href="/p{i}">p</a>'
            for i in range(1, 51))
        wide = {"https://wide.test/":
                page(links)}
        for i in range(1, 51):
            wide[f"https://wide.test/p{i}"] = \
                page("<html></html>")
        stub = Stub(wide)
        census = collect("https://wide.test/",
                         stub)
        self.assertEqual(census["attempted"], 40)
        self.assertTrue(census["partial_cap"])
        self.assertEqual(census["skipped_cap"],
                         11)
        self.assertNotIn(
            "https://wide.test/p40",
            stub.requested)
        self.assertEqual(len(stub.requested), 41)

    def test_budget_stop(self):
        clock = {"t": 0.0}

        class ClockStub(Stub):
            def __call__(self, url):
                out = super().__call__(url)
                clock["t"] += 50.0
                return out

        chain = {"https://slow.test/": page(
            "".join(f'<a href="/n{i}">n</a>'
                    for i in range(1, 6)))}
        for i in range(1, 6):
            chain[f"https://slow.test/n{i}"] = \
                page("<html></html>")
        census = bot.crawl_collect(
            "https://slow.test/",
            fetch=ClockStub(chain),
            sleep_fn=lambda s: None,
            now_fn=lambda: clock["t"])
        self.assertEqual(census["attempted"], 2)
        self.assertTrue(census["partial_budget"])
        card = bot.crawl_card(
            "https://slow.test/",
            fetch=Stub(chain),
            sleep_fn=lambda s: None,
            now_fn=lambda: 0.0)
        self.assertIn("40 جلباً", card)

    def test_timeout_and_network_classes(self):
        def flaky(url):
            if url.endswith("/robots.txt"):
                return page("", ctype="text/plain")
            if url.endswith("/slow"):
                raise TimeoutError("too slow")
            if url.endswith("/down"):
                raise urllib.error.URLError("x")
            if url == "https://err.test/":
                return page(
                    '<a href="/slow">s</a>'
                    '<a href="/down">d</a>'
                    '<a href="/ok">o</a>')
            return page("<html></html>")

        census = bot.crawl_collect(
            "https://err.test/", fetch=flaky,
            sleep_fn=lambda s: None,
            now_fn=lambda: 0.0)
        self.assertEqual(census["attempted"], 4)
        self.assertEqual(census["timeouts"], 1)
        self.assertEqual(census["net_errors"], 1)
        self.assertEqual(census["fetched_ok"], 2)


class TestRobots(unittest.TestCase):

    def test_parse_star_group(self):
        text = ("User-agent: googlebot\n"
                "Disallow: /g/\n\n"
                "User-agent: *\n"
                "Disallow: /private/\n"
                "Disallow:\n"
                "Disallow: /tmp # comment\n")
        self.assertEqual(
            bot._crawl_parse_robots(text),
            ["/private/", "/tmp"])

    def test_parse_no_star_group(self):
        text = ("User-agent: googlebot\n"
                "Disallow: /g/\n")
        self.assertEqual(
            bot._crawl_parse_robots(text), [])

    def test_unreachable_start_only(self):
        stub = Stub(PAGES, robots_raises=True)
        census = collect("https://site.test/",
                         stub)
        self.assertEqual(census["robots_state"],
                         "unknown")
        self.assertEqual(census["attempted"], 1)
        self.assertEqual(
            census["held_robots_unknown"], 7)
        self.assertEqual(
            census["discovered_total"], 11)

    def test_5xx_is_unknown(self):
        stub = Stub(PAGES, robots_status=503)
        census = collect("https://site.test/",
                         stub)
        self.assertEqual(census["robots_state"],
                         "unknown")
        self.assertEqual(census["attempted"], 1)

    def test_404_is_absent_and_crawl_proceeds(self):
        stub = Stub(PAGES, robots_status=404)
        census = collect("https://site.test/",
                         stub)
        self.assertEqual(census["robots_state"],
                         "absent")
        self.assertEqual(
            census["robots_blocked"], 0)
        self.assertIn(
            "https://site.test/private/secret",
            stub.requested)

    def test_start_itself_blocked(self):
        stub = Stub(PAGES, robots=(
            "User-agent: *\nDisallow: /\n"))
        census = collect("https://site.test/",
                         stub)
        self.assertEqual(census["attempted"], 0)
        self.assertEqual(
            census["robots_blocked"], 1)
        card = bot.crawl_card(
            "https://site.test/", fetch=Stub(
                PAGES, robots=(
                    "User-agent: *\n"
                    "Disallow: /\n")),
            sleep_fn=lambda s: None,
            now_fn=lambda: 0.0)
        self.assertIn("رابط البداية نفسه محظور",
                      card)


class TestNormalizeAndGroups(unittest.TestCase):

    def test_identity(self):
        self.assertEqual(
            bot._crawl_identity(
                "https://EXAMPLE.com:443/a?"
                "b=2&a=1#frag"),
            "https://example.com/a?a=1&b=2")
        self.assertEqual(
            bot._crawl_identity(
                "http://example.com"),
            "http://example.com/")
        self.assertEqual(
            bot._crawl_identity(
                "http://example.com:8080/x"),
            "http://example.com:8080/x")
        self.assertEqual(
            bot._crawl_identity(
                "http://example.com/a?x=1&x=1"),
            "http://example.com/a?x=1&x=1")

    def test_normalize_start(self):
        self.assertEqual(
            bot._crawl_normalize_start(
                "example.com/path"),
            "https://example.com/path")
        self.assertEqual(
            bot._crawl_normalize_start(
                "http://example.com"),
            "http://example.com/")
        self.assertEqual(
            bot._crawl_normalize_start(
                "https://127.0.0.1:8080/x"),
            "https://127.0.0.1:8080/x")
        for bad in ("ftp://example.com",
                    "https://user:pw@example.com/",
                    "not a url", "", "https://",
                    "javascript:alert(1)"):
            self.assertIsNone(
                bot._crawl_normalize_start(bad),
                bad)

    def test_groups(self):
        cases = {
            "https://h.test/app.js": "js",
            "https://h.test/a/b.mjs": "js",
            "https://h.test/api/users": "api",
            "https://h.test/v1/graphql": "api",
            "https://h.test/data.json": "api",
            "https://h.test/style.css": "static",
            "https://h.test/logo.png": "static",
            "https://h.test/about": "page",
            "https://h.test/capital": "page",
        }
        for url, group in cases.items():
            self.assertEqual(
                bot._crawl_group_of(url), group,
                url)


class TestFetcher(unittest.TestCase):

    def test_get_only_and_shape(self):
        captured = {}

        class FakeResp:
            status = 200

            def __init__(self):
                self.headers = \
                    email.message.Message()
                self.headers["Content-Type"] = \
                    "text/html; charset=utf-8"

            def read(self, n=-1):
                return b"<html></html>"

            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        class FakeOpener:
            def open(self, req, timeout=None):
                captured["req"] = req
                captured["timeout"] = timeout
                return FakeResp()

        with mock.patch.object(
                bot.urllib.request, "build_opener",
                lambda *a, **k: FakeOpener()):
            out = bot._crawl_fetch(
                "https://example.com/x")
        self.assertEqual(
            captured["req"].get_method(), "GET")
        self.assertIsNone(captured["req"].data)
        self.assertEqual(out["status"], 200)
        self.assertIn("html",
                      out["content_type"])
        self.assertIsNone(out["location"])


class TestExternalRedirect(unittest.TestCase):

    def test_start_redirects_to_other_host(self):
        pages = {"https://redir.test/": page(
            "", status=301,
            location="https://www.redir.test/"
                     "home")}
        stub = Stub(pages)
        census = collect("https://redir.test/",
                         stub)
        self.assertEqual(census["attempted"], 1)
        self.assertEqual(
            census["start_external_redirect"],
            "www.redir.test")
        self.assertEqual(
            census["external"],
            [("www.redir.test", 1)])
        self.assertNotIn(
            "https://www.redir.test/home",
            stub.requested)
        card = bot.crawl_card(
            "https://redir.test/",
            fetch=Stub(pages),
            sleep_fn=lambda s: None,
            now_fn=lambda: 0.0)
        self.assertIn("يحوّل إلى مضيف آخر", card)


class TestHandlers(unittest.TestCase):

    def setUp(self):
        bot.STATE.pop(CHAT, None)
        self.sent = []
        self._send = bot.send
        self._send_long = bot.send_long
        bot.send = lambda cid, text, \
            markup=None: self.sent.append(
                (cid, text, markup))
        bot.send_long = lambda cid, text, \
            markup=None: self.sent.append(
                (cid, text, markup))
        self.stub = Stub(PAGES)
        self._patches = [
            mock.patch.object(
                bot, "_crawl_fetch", self.stub),
            mock.patch.object(
                time, "sleep", lambda s: None),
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
        return [t for _c, t, _m in self.sent]

    def test_one_shot_command(self):
        bot.handle_message(self.msg(
            "/crawl https://site.test/"))
        self.assertTrue(any(
            "15 رابطاً فريداً" in t
            for t in self.texts()))
        self.assertNotIn(CHAT, bot.STATE)

    def test_two_step_flow(self):
        bot.handle_message(self.msg("/crawl"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "crawl_await_url")
        self.assertTrue(any(
            "حتى 40 جلباً" in t
            for t in self.texts()))
        self.sent.clear()
        bot.handle_message(self.msg(
            "https://site.test/"))
        self.assertTrue(any(
            "زاحف السطح العلني" in t
            for t in self.texts()))
        self.assertNotIn(CHAT, bot.STATE)

    def test_invalid_url_via_flow(self):
        bot.handle_message(self.msg("/crawl"))
        self.sent.clear()
        bot.handle_message(self.msg(
            "not a url"))
        self.assertTrue(any(
            t.startswith("❌")
            for t in self.texts()))

    def test_callback_button(self):
        with mock.patch.object(bot, "tg",
                               lambda *a, **k: {}):
            bot.handle_callback({
                "id": "cb1", "data": "crawl_card",
                "from": {"id": USER},
                "message": {"chat": {"id": CHAT}}})
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "crawl_await_url")

    def test_version_catalog_keyboard(self):
        self.assertEqual(bot.BOT_VERSION,
                         "v12.103")
        self.assertIn("(65) زاحف السطح العلني",
                      bot.CATALOG_NOTE)
        flat = str(bot.MAIN_KB)
        self.assertIn("crawl_card", flat)
        self.assertIn("زاحف السطح العلني", flat)


if __name__ == "__main__":
    unittest.main()
