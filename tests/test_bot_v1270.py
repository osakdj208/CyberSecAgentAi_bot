"""Tests for bot v12.70 — «أرشيف الروابط
وأشباحه» (/archurls), stage T2 of the
students' 100-tool table queue.

Archive INDEX metadata only — no archived
content is ever fetched. Both index APIs were
MEASURED from this egress before wiring
(2026-12-07): Wayback CDX answers with the
bot UA (slowly — ~53s for the full cap on
example.com; timeout 75s), Common Crawl
collinfo + index answer in seconds (an empty
reply without a browser UA is the measured
failure mode the bot fetchers avoid).

The merge fixture carries INDEPENDENTLY
hand-computed expectations (see
fixture_proof.py in scratch/v1270 — the same
numbers): 10 Wayback rows + 9 CC rows (1
out-of-domain rejected, 3 shared) = 15
unique URLs; classes 8/1/2/1/2/1; status
mix 12/1/1/1 on LATEST statuses; params
page x2, q x2, id x1; 4 ghosts ordered
latest-first (phpbak, internal_path, env,
zip); 13 unique paths.
"""
import json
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

USER = 670001
CHAT = 777670


def row(url, ts, status, mime):
    return {"url": url, "ts": ts,
            "status": status, "mime": mime}


WB_ROWS = [
    row("http://example.com/", "20020120142510",
        "200", "text/html"),
    row("http://example.com/about",
        "20150601120000", "200", "text/html"),
    row("https://example.com/about",
        "20200101000000", "200", "text/html"),
    row("http://example.com/app.js",
        "20180304050607", "200",
        "application/javascript"),
    row("http://example.com/api/users",
        "20210607080910", "200",
        "application/json"),
    row("http://example.com/backup.zip",
        "20190202020202", "200",
        "application/zip"),
    row("http://example.com/.env",
        "20220303030303", "200", "text/plain"),
    row("http://example.com/search?q=haris&page=2",
        "20170505050505", "200", "text/html"),
    row("http://blog.example.com/post?id=7",
        "20160808080808", "404", "text/html"),
    row("http://example.com/old-page",
        "20100101010101", "301", "text/html"),
]

CC_ROWS = [
    row("http://example.com/", "20240102030405",
        "200", "text/html"),
    row("http://example.com/app.js",
        "20240203040506", "200", "text/javascript"),
    row("http://example.com/style.css",
        "20240304050607", "200", "text/css"),
    row("http://example.com/api/users",
        "20240405060708", "500",
        "application/json"),
    row("http://example.com/search?q=haris&page=3",
        "20240506070809", "200", "text/html"),
    row("http://example.com/admin/",
        "20240607080910", "200", "text/html"),
    row("http://example.com/wp-config.php.bak",
        "20240708091011", "200", "text/plain"),
    row("http://other.org/steal",
        "20240101010101", "200", "text/html"),
    row("http://example.com/data.json",
        "20240809101112", "200",
        "application/json"),
]

SITEMAP_FLAT = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    "<urlset>\n"
    "<url><loc>https://example.com/</loc></url>\n"
    "<url><loc>https://example.com/a</loc></url>\n"
    "<url><loc>https://example.com/b</loc></url>\n"
    "</urlset>")
SITEMAP_INDEX = (
    "<sitemapindex>\n"
    "<sitemap><loc>https://example.com/s1.xml"
    "</loc></sitemap>\n"
    "<sitemap><loc>https://example.com/s2.xml"
    "</loc></sitemap>\n"
    "</sitemapindex>")
SITEMAP_CHILD_1 = (
    "<urlset>\n"
    "<url><loc>https://example.com/x</loc></url>\n"
    "<url><loc>https://example.com/y</loc></url>\n"
    "</urlset>")
SITEMAP_CHILD_2 = (
    "<urlset>\n"
    "<url><loc>https://example.com/z</loc></url>\n"
    "</urlset>")
ROBOTS = ("User-agent: *\n"
          "Disallow: /admin/\n"
          "Disallow: /private/\n"
          "Disallow: \n"
          "Allow: /\n")

INDEX_OK = {
    "sitemap": {"ok": True, "count": 3,
                "urls": ["https://example.com/",
                         "https://example.com/a",
                         "https://example.com/b"],
                "children_found": 0,
                "children_fetched": 0},
    "robots": {"ok": True, "count": 2,
               "paths": ["/admin/", "/private/"]}}


def text_fetch(url, timeout=0, cap=0):
    return {
        "https://example.com/sitemap.xml":
            SITEMAP_FLAT,
        "https://example.com/robots.txt": ROBOTS,
    }[url]


def full_report(**over):
    kw = {
        "wayback_fetch": lambda d: (WB_ROWS, False),
        "cc_fetch": lambda d: (CC_ROWS, False),
        "text_fetch": text_fetch}
    kw.update(over)
    return bot.archive_report("example.com", **kw)


class TestMergeFixture(unittest.TestCase):

    def test_hand_computed_merge(self):
        merged = bot.arch_merge(
            "example.com", (WB_ROWS, False),
            (CC_ROWS, False))
        self.assertEqual(len(merged["urls"]), 15)
        wb = merged["per_source"]["wayback"]
        cc = merged["per_source"]["commoncrawl"]
        self.assertEqual((wb["rows"], wb["unique"]),
                         (10, 10))
        self.assertEqual((cc["rows"], cc["unique"]),
                         (9, 8))
        self.assertNotIn("http://other.org/steal",
                         merged["urls"])
        api = merged["urls"][
            "http://example.com/api/users"]
        self.assertEqual(api["status"], "500")
        self.assertEqual(api["first"],
                         "20210607080910")
        self.assertEqual(api["last"],
                         "20240405060708")
        self.assertEqual(
            api["sources"],
            {"wayback", "commoncrawl"})

    def test_hand_computed_stats(self):
        merged = bot.arch_merge(
            "example.com", (WB_ROWS, False),
            (CC_ROWS, False))
        stats = bot._arch_census_stats(
            merged["urls"])
        self.assertEqual(stats["classes"], {
            "صفحات": 8, "سكربتات JS": 1,
            "واجهات وبيانات JSON": 2,
            "ملفات ثابتة": 1, "أرشيفات ونسخ": 2,
            "أخرى": 1})
        self.assertEqual(stats["status_mix"], {
            "2xx": 12, "3xx": 1, "4xx": 1,
            "5xx": 1, "غير مسجّلة": 0})
        self.assertEqual(stats["oldest"],
                         "20020120142510")
        self.assertEqual(stats["newest"],
                         "20240809101112")
        self.assertEqual(
            stats["params"],
            [("page", 2), ("q", 2), ("id", 1)])
        self.assertEqual(
            [(g[0], g[2]) for g in stats["ghosts"]],
            [("http://example.com/wp-config.php.bak",
              "phpbak"),
             ("http://example.com/admin/",
              "internal_path"),
             ("http://example.com/.env", "env"),
             ("http://example.com/backup.zip",
              "zip")])

    def test_card_lines(self):
        rep = full_report()
        card = rep["census"]
        self.assertIn("15 رابطاً فريداً", card)
        self.assertIn("من 2002-01-20 إلى "
                      "2024-08-09", card)
        self.assertIn("📋 عيّنة مسارات (13 من 13)",
                      card)
        self.assertIn("page ×2", card)
        self.assertIn("sitemap.xml: 3 رابطاً "
                      "منشوراً", card)
        self.assertIn("robots.txt: 2 مسار "
                      "Disallow معلن", card)
        self.assertEqual(rep["ghosts_count"], 4)
        self.assertIn("archghosts:example.com",
                      str(rep["kb"]))
        self.assertIn("كان علنياً في تاريخ "
                      "أرشفته", rep["ghosts"])
        self.assertIn("آخر أرشفة 2024-07-08",
                      rep["ghosts"])


class TestFetchers(unittest.TestCase):

    def test_wayback_parse_and_url(self):
        seen = []
        body = json.dumps([
            ["original", "timestamp", "statuscode",
             "mimetype"],
            ["http://example.com/a",
             "20200101000000", "200", "text/html"],
            ["http://example.com/b",
             "20210101000000", "404", "text/html"],
            "garbage", ["only-one"]])

        def gt(url, timeout=0, cap=0):
            seen.append(url)
            return body

        rows, truncated = bot._arch_fetch_wayback(
            "example.com", get_text=gt)
        self.assertEqual(len(rows), 2)
        self.assertFalse(truncated)
        self.assertEqual(rows[0]["url"],
                         "http://example.com/a")
        self.assertEqual(rows[1]["status"], "404")
        self.assertIn("url=example.com%2F%2A",
                      seen[0])
        self.assertIn("collapse=urlkey", seen[0])
        self.assertIn("limit=5000", seen[0])
        self.assertIn(
            "fl=original%2Ctimestamp%2Cstatuscode"
            "%2Cmimetype", seen[0])

    def test_wayback_cap_truncation(self):
        body = json.dumps(
            [["original", "timestamp", "statuscode",
              "mimetype"]] + [
                [f"http://example.com/p{i}",
                 "20200101000000", "200",
                 "text/html"]
                for i in range(bot._ARCH_ROW_CAP)])
        rows, truncated = bot._arch_fetch_wayback(
            "example.com",
            get_text=lambda u, timeout=0, cap=0:
            body)
        self.assertEqual(len(rows),
                         bot._ARCH_ROW_CAP)
        self.assertTrue(truncated)

    def test_wayback_failures(self):
        def boom(url, timeout=0, cap=0):
            raise OSError("down")

        self.assertIsNone(bot._arch_fetch_wayback(
            "example.com", get_text=boom))
        self.assertIsNone(bot._arch_fetch_wayback(
            "example.com",
            get_text=lambda u, timeout=0, cap=0:
            "not json"))
        self.assertIsNone(bot._arch_fetch_wayback(
            "example.com",
            get_text=lambda u, timeout=0, cap=0:
            "{}"))

    def test_cc_parse_and_url(self):
        seen = []
        lines = "\n".join([
            json.dumps({
                "url": "http://example.com/a",
                "timestamp": "20250101000000",
                "status": "200", "mime": "text/html"}),
            "not json",
            json.dumps({"no_url": 1}),
            json.dumps({
                "url": "http://example.com/b",
                "timestamp": "20250202000000",
                "status": "301",
                "mime": "text/html"})])

        def gt(url, timeout=0, cap=0):
            seen.append(url)
            return lines

        rows, truncated = \
            bot._arch_fetch_commoncrawl(
                "example.com", get_text=gt,
                get_json=lambda u, timeout=0: [
                    {"id": "CC-MAIN-2026-47"}])
        self.assertEqual(len(rows), 2)
        self.assertFalse(truncated)
        self.assertEqual(rows[1]["status"], "301")
        self.assertIn("CC-MAIN-2026-47-index",
                      seen[0])
        self.assertIn("url=*.example.com", seen[0])

    def test_cc_failures(self):
        def boom(url, timeout=0):
            raise OSError("down")

        self.assertIsNone(
            bot._arch_fetch_commoncrawl(
                "example.com", get_json=boom))
        self.assertIsNone(
            bot._arch_fetch_commoncrawl(
                "example.com",
                get_json=lambda u, timeout=0: []))
        self.assertIsNone(
            bot._arch_fetch_commoncrawl(
                "example.com",
                get_json=lambda u, timeout=0: [
                    {"id": "CC-MAIN-2026-47"}],
                get_text=boom))


class TestGhosts(unittest.TestCase):

    def test_positives(self):
        cases = {
            "http://example.com/.env": "env",
            "http://example.com/x/.env.local":
                "env",
            "http://example.com/.git/HEAD":
                "git_head",
            "http://example.com/repo/.git/config":
                "git_config",
            "http://example.com/backup.zip": "zip",
            "http://example.com/site.tar.gz":
                "zip",
            "http://example.com/dump.sql": "sql",
            "http://example.com/wp-config.php.bak":
                "phpbak",
            "http://example.com/web.config":
                "webconfig",
            "http://example.com/Dockerfile":
                "dockerfile",
            "http://example.com/phpmyadmin/":
                "phpmyadmin",
            "http://example.com/admin/":
                "internal_path",
            "http://example.com/a/admin/panel.php":
                "internal_path",
            "http://example.com/backups":
                "internal_path",
            "http://example.com/old.bak": "bak",
        }
        for url, kind in cases.items():
            self.assertEqual(
                bot._arch_ghost_kind(url), kind,
                url)

    def test_near_miss_negatives(self):
        for url in (
                "http://example.com/administration/",
                "http://example.com/internal-"
                "combustion.html",
                "http://example.com/environment/"
                "setup",
                "http://example.com/files/"
                "backup.html",
                "http://example.com/admin-panel/",
                "http://example.com/blog/my-backup-"
                "story",
                "http://example.com/about",
                "http://example.com/",
                "http://example.com/myconfig.yml",
                "http://example.com/env",
        ):
            self.assertIsNone(
                bot._arch_ghost_kind(url), url)

    def test_ghosts_cap(self):
        many = [row(f"http://example.com/b{i}.zip",
                    f"202401{i % 28 + 1:02d}000000",
                    "200", "application/zip")
                for i in range(45)]
        rep = bot.archive_report(
            "example.com",
            wayback_fetch=lambda d: (many, False),
            cc_fetch=lambda d: ([], False),
            indexes_fetch=lambda d, gt=None:
            INDEX_OK)
        self.assertEqual(rep["ghosts_count"], 45)
        self.assertIn("…و5 شبحاً آخر لم تُعرض",
                      rep["ghosts"])


class TestClassify(unittest.TestCase):

    def test_matrix(self):
        cases = [
            ("http://e.com/app.js", "", "سكربتات JS"),
            ("http://e.com/data.json", "",
             "واجهات وبيانات JSON"),
            ("http://e.com/api/users",
             "application/json",
             "واجهات وبيانات JSON"),
            ("http://e.com/about", "text/html",
             "صفحات"),
            ("http://e.com/x.php", "", "صفحات"),
            ("http://e.com/style.css", "",
             "ملفات ثابتة"),
            ("http://e.com/a.zip", "",
             "أرشيفات ونسخ"),
            ("http://e.com/.env", "text/plain",
             "أخرى"),
            ("http://e.com/feed.xml", "text/xml",
             "أخرى"),
        ]
        for url, mime, label in cases:
            self.assertEqual(
                bot._arch_classify_url(url, mime),
                label, url)


class TestLegC(unittest.TestCase):

    def test_flat_and_robots(self):
        idx = bot._arch_fetch_indexes(
            "example.com", text_fetch)
        self.assertTrue(idx["sitemap"]["ok"])
        self.assertEqual(idx["sitemap"]["count"], 3)
        self.assertTrue(idx["robots"]["ok"])
        self.assertEqual(idx["robots"]["count"], 2)
        self.assertEqual(idx["robots"]["paths"],
                         ["/admin/", "/private/"])

    def test_sitemap_index(self):
        def fetch(url, timeout=0, cap=0):
            return {
                "https://example.com/sitemap.xml":
                    SITEMAP_INDEX,
                "https://example.com/s1.xml":
                    SITEMAP_CHILD_1,
                "https://example.com/s2.xml":
                    SITEMAP_CHILD_2,
                "https://example.com/robots.txt":
                    ROBOTS,
            }[url]

        idx = bot._arch_fetch_indexes(
            "example.com", fetch)
        self.assertEqual(idx["sitemap"]["count"], 3)
        self.assertEqual(
            idx["sitemap"]["children_found"], 2)
        self.assertEqual(
            idx["sitemap"]["children_fetched"], 2)

    def test_failures_declared_in_card(self):
        def boom(url, timeout=0, cap=0):
            raise OSError("down")

        rep = full_report(text_fetch=boom)
        self.assertIn("sitemap.xml: ⚠️ تعذّر جلبه",
                      rep["census"])
        self.assertIn("robots.txt: ⚠️ تعذّر جلبه",
                      rep["census"])


class TestFailureCards(unittest.TestCase):

    def test_one_source_failed(self):
        rep = full_report(
            wayback_fetch=lambda d: None)
        self.assertIn("8 رابطاً فريداً",
                      rep["census"])
        self.assertIn("تعذّر هذا الفهرس",
                      rep["census"])
        self.assertIn("Wayback Machine",
                      rep["census"])

    def test_both_failed(self):
        rep = full_report(
            wayback_fetch=lambda d: None,
            cc_fetch=lambda d: None)
        self.assertIn("تعذّر فهرسا الأرشيف العام",
                      rep["census"])
        self.assertIsNone(rep["ghosts"])
        self.assertIsNone(rep["kb"])

    def test_truncation_declared(self):
        rep = full_report(
            wayback_fetch=lambda d: (WB_ROWS, True))
        self.assertIn("بلغ سقف 5000 صف",
                      rep["census"])

    def test_zero_urls_honest(self):
        rep = full_report(
            wayback_fetch=lambda d: ([], False),
            cc_fetch=lambda d: ([], False))
        self.assertIn("0 رابطاً فريداً",
                      rep["census"])
        self.assertIn("لم تُرجع الفهارس الناجحة "
                      "أي رابط مؤرشف", rep["census"])
        self.assertIn("👻 الأشباح: لا روابط "
                      "مطابقة", rep["census"])
        self.assertIsNone(rep["kb"])

    def test_invalid_domain(self):
        rep = bot.archive_report("not a domain")
        self.assertTrue(
            rep["census"].startswith("❌"))
        self.assertIsNone(rep["domain"])

    def test_long_domain_ghosts_follow(self):
        dom = "a" * 45 + ".example.com"
        rows = [
            row(f"http://{dom}/.env",
                "20240101000000", "200",
                "text/plain"),
            row(f"http://{dom}/", "20240101000000",
                "200", "text/html")]
        rep = bot.archive_report(
            dom,
            wayback_fetch=lambda d: (rows, False),
            cc_fetch=lambda d: ([], False),
            indexes_fetch=lambda d, gt=None:
            INDEX_OK)
        self.assertIsNone(rep["kb"])
        self.assertIsNotNone(rep["ghosts"])
        self.assertIn("تُعرض في الرسالة التالية",
                      rep["census"])


class TestHandlers(unittest.TestCase):

    def setUp(self):
        bot.STATE.pop(CHAT, None)
        self.sent = []
        self._send = bot.send
        self._send_long = bot.send_long
        bot.send = lambda cid, text, markup=None: \
            self.sent.append((cid, text, markup))
        bot.send_long = lambda cid, text, \
            markup=None: self.sent.append(
                (cid, text, markup))
        self._patches = [
            mock.patch.object(
                bot, "_arch_fetch_wayback",
                lambda d: (WB_ROWS, False)),
            mock.patch.object(
                bot, "_arch_fetch_commoncrawl",
                lambda d: (CC_ROWS, False)),
            mock.patch.object(
                bot, "_arch_fetch_indexes",
                lambda d, gt=None: INDEX_OK),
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
            "/archurls example.com"))
        self.assertTrue(any(
            "15 رابطاً فريداً" in t
            for t in self.texts()))
        census = [m for _c, _t, m in self.sent
                  if m and "archghosts" in str(m)]
        self.assertTrue(census)
        self.assertNotIn(CHAT, bot.STATE)

    def test_two_step_flow(self):
        bot.handle_message(self.msg("/archurls"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "archurls_await_domain")
        self.sent.clear()
        bot.handle_message(self.msg("example.com"))
        self.assertTrue(any(
            "أرشيف الروابط" in t
            for t in self.texts()))
        self.assertNotIn(CHAT, bot.STATE)

    def test_invalid_domain_via_flow(self):
        bot.handle_message(self.msg("/archurls"))
        self.sent.clear()
        bot.handle_message(self.msg("not a domain"))
        self.assertTrue(any(
            t.startswith("❌")
            for t in self.texts()))

    def test_callback_button(self):
        with mock.patch.object(bot, "tg",
                               lambda *a, **k: {}):
            bot.handle_callback({
                "id": "cb1", "data": "archurls_card",
                "from": {"id": USER},
                "message": {"chat": {"id": CHAT}}})
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "archurls_await_domain")

    def test_ghosts_callback(self):
        with mock.patch.object(bot, "tg",
                               lambda *a, **k: {}):
            bot.handle_callback({
                "id": "cb2",
                "data": "archghosts:example.com",
                "from": {"id": USER},
                "message": {"chat": {"id": CHAT}}})
        self.assertTrue(any(
            "أشباح example.com الأرشيفية (4)" in t
            for t in self.texts()))

    def test_archive_command_not_shadowed(self):
        bot.handle_message(self.msg("/archive"))
        self.assertEqual(
            bot.STATE[CHAT]["step"],
            "archive_await_domain")

    def test_version_catalog_keyboard(self):
        self.assertEqual(bot.BOT_VERSION, "v12.103")
        self.assertIn("(64) أرشيف الروابط وأشباحه",
                      bot.CATALOG_NOTE)
        flat = str(bot.MAIN_KB)
        self.assertIn("archurls_card", flat)
        self.assertIn("أرشيف الروابط", flat)


if __name__ == "__main__":
    unittest.main()
