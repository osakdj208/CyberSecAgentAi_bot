"""Bot v12.13 archive leak card (Wayback Machine):
(1) CDX index queries list the domain's archived JS/JSON/.env
    files; the latest known capture per file is resolved via
    the availability API (CDX timestamps as floor) and fetched
    raw (id_) and scanned with the v12.8 secret families;
(2) findings carry the original file URL, the capture date,
    the line, and a MASKED value only — raw secrets never
    reach the card;
(3) archive-down is an explicit honest error, and the zero
    state is honest; coverage limits are declared in the card.
All network access is faked with recorded real-shaped payloads.
Sample secrets below are FAKE fixtures assembled from fragments."""
import os
import sys
import tempfile
import unittest
from unittest import mock

os.environ["ENGINE_API_TOKEN"] = "test-engine-token"
os.environ["SCAN_APPROVAL_SECRET"] = "test-approval-secret-at-least-32-bytes"
os.environ["BOT_DB_PATH"] = os.path.join(tempfile.mkdtemp(), "test.db")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import bot

FAKE_STRIPE = "sk_live_" + "4eC39HqLyjWDarjt" + "T1zdp7dc"
FAKE_AWS = "AKIA" + "K7X9P2QW8ZRT4MNB"

# Recorded real-shaped CDX JSON payload (header + rows), as the
# CDX API returns it: [timestamp, original, mimetype, statuscode].
CDX_PAYLOAD = [
    ["timestamp", "original", "mimetype", "statuscode"],
    ["20200101000000", "http://site.example/", "text/html", "200"],
    ["20190502030405", "http://site.example/app.js",
     "application/javascript", "200"],
    ["20210304050607", "http://site.example/app.js",
     "application/javascript", "200"],
    ["20180101000000", "http://site.example/old.js",
     "application/javascript", "404"],
    ["20220607080910", "http://site.example/.env",
     "text/plain", "200"],
    ["20230102030405", "http://site.example/config.json",
     "application/json", "200"],
    ["20200101000000", "http://site.example/style.css",
     "text/css", "200"],
    ["bad-row"],
    ["20240101000000", "https://cdn.site.example/lib.min.js?v=3",
     "application/javascript", "200"],
]


def fake_cdx(domain):
    assert domain == "site.example"
    return bot.archive_parse_cdx(CDX_PAYLOAD)


class ParseTest(unittest.TestCase):
    def test_parse_skips_header_and_bad_rows(self):
        rows = bot.archive_parse_cdx(CDX_PAYLOAD)
        self.assertEqual(len(rows), 8)
        self.assertTrue(all(r["ts"].isdigit() for r in rows))
        self.assertEqual(rows[0]["original"], "http://site.example/")

    def test_parse_rejects_non_list(self):
        self.assertEqual(bot.archive_parse_cdx({"x": 1}), [])
        self.assertEqual(bot.archive_parse_cdx(None), [])


class ClassifyTest(unittest.TestCase):
    def test_kinds(self):
        self.assertEqual(bot._archive_classify(
            "http://a.example/x/app.js"), "js")
        self.assertEqual(bot._archive_classify(
            "http://a.example/x/app.JS?v=2"), "js")
        self.assertEqual(bot._archive_classify(
            "http://a.example/data.json"), "json")
        self.assertEqual(bot._archive_classify(
            "http://a.example/.env"), "env")
        self.assertEqual(bot._archive_classify(
            "http://a.example/.env.production"), "env")
        self.assertIsNone(bot._archive_classify(
            "http://a.example/style.css"))
        self.assertIsNone(bot._archive_classify(
            "http://a.example/env.js.bak"))
        self.assertIsNone(bot._archive_classify(
            "http://a.example/page.html"))


class SelectTest(unittest.TestCase):
    def test_latest_per_url_and_status_filter(self):
        items = bot.archive_select(fake_cdx("site.example"))
        by_url = {i["original"]: i for i in items}
        # newest capture of app.js wins
        self.assertEqual(by_url["http://site.example/app.js"]["ts"],
                         "20210304050607")
        # 404-status file excluded; css/html excluded
        self.assertNotIn("http://site.example/old.js", by_url)
        self.assertNotIn("http://site.example/style.css", by_url)
        self.assertNotIn("http://site.example/", by_url)

    def test_env_first_then_recency(self):
        items = bot.archive_select(fake_cdx("site.example"))
        self.assertEqual(items[0]["kind"], "env")
        self.assertEqual(items[0]["original"],
                         "http://site.example/.env")

    def test_cap_enforced(self):
        rows = [{"ts": f"2020{i:06d}", "status": "200",
                 "mimetype": "application/javascript",
                 "original": f"http://a.example/f{i}.js"}
                for i in range(40)]
        self.assertEqual(len(bot.archive_select(rows)), 25)
        self.assertEqual(len(bot.archive_select(rows, cap=3)), 3)


class CardTest(unittest.TestCase):
    def _run(self, bodies, avail=None, cdx=fake_cdx):
        def cap_fetch(ts, original):
            if original not in bodies:
                raise OSError("no capture")
            return bodies[original]
        return bot.archive_card_lookup(
            "site.example", cdx_fetch=cdx,
            avail_fetch=avail or (lambda url: None),
            cap_fetch=cap_fetch)

    def test_detects_planted_key_masked_and_dated(self):
        bodies = {
            "http://site.example/.env":
                f"APP=shop\nAWS_KEY={FAKE_AWS}\nDB=1\n",
            "http://site.example/app.js":
                f"var k = '{FAKE_STRIPE}';\n",
            "http://site.example/config.json": '{"a": 1}\n',
            "https://cdn.site.example/lib.min.js?v=3": "clean();\n",
        }
        card = self._run(bodies)
        self.assertIn("فُحص 4", card)
        self.assertNotIn(FAKE_STRIPE, card)
        self.assertNotIn(FAKE_AWS, card)
        self.assertIn(bot._mask_secret(FAKE_STRIPE), card)
        self.assertIn(bot._mask_secret(FAKE_AWS), card)
        self.assertIn("http://site.example/app.js", card)
        self.assertIn("2021-03-04", card)     # capture date shown
        self.assertIn("2022-06-07", card)     # .env capture date
        self.assertIn("تدويره فوراً", card)   # rotate warning

    def test_availability_upgrades_to_latest_capture(self):
        seen = {}

        def cap_fetch(ts, original):
            seen[original] = ts
            return "clean();\n"

        def avail(url):
            if url.endswith("/app.js"):
                return "20250102030405"
            return None

        bot.archive_card_lookup(
            "site.example", cdx_fetch=fake_cdx, avail_fetch=avail,
            cap_fetch=cap_fetch)
        self.assertEqual(seen["http://site.example/app.js"],
                         "20250102030405")
        # other files keep their CDX timestamp
        self.assertEqual(seen["http://site.example/.env"],
                         "20220607080910")

    def test_availability_failure_falls_back(self):
        def avail(url):
            raise OSError("avail down")

        card = self._run({"http://site.example/.env": "A=1\n",
                          "http://site.example/app.js": "x();\n",
                          "http://site.example/config.json": "{}\n",
                          "https://cdn.site.example/lib.min.js?v=3":
                              "y();\n"},
                         avail=avail)
        self.assertIn("فُحص 4", card)

    def test_capture_failure_declared_partial(self):
        bodies = {"http://site.example/.env": "A=1\n"}
        card = self._run(bodies)
        self.assertIn("تعذّر جلب 3 نسخة مؤرشفة", card)
        self.assertIn("لا تسرّب ظاهر", card)

    def test_honest_zero_clean_archive(self):
        bodies = {
            "http://site.example/.env": "APP=shop\nDB_HOST=db\n",
            "http://site.example/app.js": "var x = 1;\n",
            "http://site.example/config.json": '{"a": 1}\n',
            "https://cdn.site.example/lib.min.js?v=3": "clean();\n",
        }
        card = self._run(bodies)
        self.assertIn("✅ لا تسرّب ظاهر في النسخ المؤرشفة "
                      "المفحوصة.", card)

    def test_zero_when_no_matching_files(self):
        def cdx(domain):
            return bot.archive_parse_cdx([
                ["timestamp", "original", "mimetype", "statuscode"],
                ["20200101000000", "http://site.example/",
                 "text/html", "200"]])
        card = bot.archive_card_lookup(
            "site.example", cdx_fetch=cdx,
            avail_fetch=lambda url: None,
            cap_fetch=lambda ts, url: "")
        self.assertIn("لا تسرّب ظاهر", card)
        self.assertIn("لم يُعثر في الفهرس", card)

    def test_archive_down_is_honest_error(self):
        def dead(domain):
            raise OSError("wayback down")
        card = bot.archive_card_lookup(
            "site.example", cdx_fetch=dead,
            avail_fetch=lambda url: None,
            cap_fetch=lambda ts, url: "")
        self.assertTrue(card.startswith("❌"))
        self.assertIn("تعذّر الوصول إلى الأرشيف", card)

    def test_invalid_domain_rejected(self):
        card = bot.archive_card_lookup("not a host!!")
        self.assertTrue(card.startswith("❌"))

    def test_url_input_reduced_to_domain(self):
        seen = {}

        def cdx(domain):
            seen["domain"] = domain
            return []

        card = bot.archive_card_lookup(
            "https://sub.site.example/path", cdx_fetch=cdx,
            avail_fetch=lambda url: None,
            cap_fetch=lambda ts, url: "")
        self.assertEqual(seen["domain"], "sub.site.example")
        self.assertIn("لا تسرّب ظاهر", card)

    def test_fmt_date(self):
        self.assertEqual(bot._archive_fmt_date("20210304050607"),
                         "2021-03-04")
        self.assertEqual(bot._archive_fmt_date("junk"), "junk")


class WiringTest(unittest.TestCase):
    def test_menu_button_present(self):
        callbacks = [btn["callback_data"]
                     for row in bot.MAIN_KB["inline_keyboard"]
                     for btn in row]
        self.assertIn("archive_leaks", callbacks)

    def test_version_bumped(self):
        self.assertEqual(bot.BOT_VERSION, "v12.102")

    def test_caps(self):
        self.assertEqual(bot._ARCHIVE_MAX_FILES, 25)

    def test_command_sets_state(self):
        sent = []
        with mock.patch.object(
                bot, "send",
                lambda chat_id, text, markup=None: sent.append(text)):
            bot.handle_message({"chat": {"id": 99131},
                                "from": {"id": 99131},
                                "text": "/archive"})
        self.assertEqual(bot.STATE[99131]["step"],
                         "archive_await_domain")
        self.assertTrue(any("الأرشيف" in t for t in sent))
        bot.STATE.pop(99131, None)


if __name__ == "__main__":
    unittest.main()
