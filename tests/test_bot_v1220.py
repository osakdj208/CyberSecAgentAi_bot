"""Bot v12.20 leak time machine: every archive finding is
dated with the EARLIEST capture of the same file URL.
archive_select tracks first_ts (minimum across all CDX
rows for the URL) alongside the unchanged latest "ts";
archive_collect attaches first_seen + age (against an
injectable now) to each finding. A URL whose rows carry
no usable timestamp yields first_seen=None, is counted in
first_unknown, and renders WITHOUT a date — a date is
never invented. Recorded multi-capture payload: app.js
captured 2019/2021/2024 -> earliest 2019 wins."""
import datetime
import os
import sys
import tempfile
import unittest

os.environ["ENGINE_API_TOKEN"] = "test-engine-token"
os.environ["SCAN_APPROVAL_SECRET"] = \
    "test-approval-secret-at-least-32-bytes"
os.environ["BOT_DB_PATH"] = os.path.join(
    tempfile.mkdtemp(), "test.db")
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import bot

FAKE_STRIPE = "sk_live_" + "4eC39HqLyjWDarjt" + "T1zdp7dc"
NOW = datetime.datetime(2024, 6, 15,
                        tzinfo=datetime.timezone.utc)

ROWS = [
    {"ts": "20210304050607", "status": "200",
     "mimetype": "application/javascript",
     "original": "http://site.example/app.js"},
    {"ts": "20190502030405", "status": "200",
     "mimetype": "application/javascript",
     "original": "http://site.example/app.js"},
    {"ts": "20240101000000", "status": "200",
     "mimetype": "application/javascript",
     "original": "http://site.example/app.js"},
]


class AgeTextTest(unittest.TestCase):
    def test_months_math(self):
        self.assertEqual(
            bot._archive_age_text("20190502030405", NOW),
            "منذ ~61 شهراً")
        self.assertEqual(
            bot._archive_age_text("20240601000000", NOW),
            "منذ أقل من شهر")
        self.assertEqual(
            bot._archive_age_text("20240510000000", NOW),
            "منذ شهر تقريباً")
        self.assertEqual(
            bot._archive_age_text("20240410000000", NOW),
            "منذ شهرين تقريباً")

    def test_unusable_timestamps_yield_none(self):
        self.assertIsNone(bot._archive_age_text("", NOW))
        self.assertIsNone(bot._archive_age_text(None, NOW))
        self.assertIsNone(bot._archive_age_text("bad", NOW))
        self.assertIsNone(
            bot._archive_age_text("20300101000000", NOW))


class SelectFirstTsTest(unittest.TestCase):
    def test_first_ts_is_minimum_latest_unchanged(self):
        items = bot.archive_select(ROWS)
        self.assertEqual(len(items), 1)
        self.assertEqual(items[0]["ts"], "20240101000000")
        self.assertEqual(items[0]["first_ts"], "20190502030405")


def _collect(rows, cap_body, avail=None):
    return bot.archive_collect(
        "site.example",
        cdx_fetch=lambda domain: rows,
        avail_fetch=avail or (lambda original: None),
        cap_fetch=lambda ts, original: cap_body,
        now=NOW)


class CollectTimeMachineTest(unittest.TestCase):
    def test_earliest_attached_to_finding(self):
        res = _collect(ROWS, f'var k = "{FAKE_STRIPE}";')
        self.assertTrue(res["ok"])
        self.assertEqual(len(res["findings"]), 1)
        hit = res["findings"][0]
        self.assertEqual(hit["first_seen"], "2019-05-02")
        self.assertEqual(hit["age"], "منذ ~61 شهراً")
        self.assertEqual(res["first_unknown"], 0)
        self.assertNotIn(FAKE_STRIPE, repr(res))

    def test_unknown_date_counted_never_invented(self):
        rows = [{"ts": "", "status": "200",
                 "mimetype": "application/javascript",
                 "original": "http://site.example/a.js"}]
        res = _collect(rows, f'var k = "{FAKE_STRIPE}";')
        self.assertTrue(res["ok"])
        self.assertEqual(len(res["findings"]), 1)
        self.assertIsNone(res["findings"][0]["first_seen"])
        self.assertEqual(res["first_unknown"], 1)

    def test_card_renders_first_seen_and_unknown(self):
        card = bot.archive_card_lookup(
            "site.example",
            cdx_fetch=lambda domain: ROWS,
            avail_fetch=lambda original: None,
            cap_fetch=lambda ts, original:
                f'var k = "{FAKE_STRIPE}";',
            now=NOW)
        self.assertIn("أول ظهور علني معروف لهذا الملف: "
                      "2019-05-02 (منذ ~61 شهراً)", card)
        self.assertIn("كلما طال زمن الانكشاف", card)
        self.assertNotIn(FAKE_STRIPE, card)
        rows = [{"ts": "", "status": "200",
                 "mimetype": "application/javascript",
                 "original": "http://site.example/a.js"}]
        card2 = bot.archive_card_lookup(
            "site.example",
            cdx_fetch=lambda domain: rows,
            avail_fetch=lambda original: None,
            cap_fetch=lambda ts, original:
                f'var k = "{FAKE_STRIPE}";',
            now=NOW)
        self.assertIn("تعذّر تحديد أول ظهور لـ1", card2)
        self.assertNotIn("أول ظهور علني معروف لهذا الملف",
                         card2)


class ExposureIntegrationTest(unittest.TestCase):
    def test_report_shows_first_seen(self):
        import test_bot_v1214 as v14
        deps = v14.clean_deps(
            archive_cdx_fetch=lambda domain: ROWS,
            archive_avail_fetch=lambda original: None,
            archive_cap_fetch=lambda ts, original:
                f'var k = "{FAKE_STRIPE}";')
        text = bot.exposure_report("site.example", deps=deps)
        self.assertIn("أول ظهور علني معروف: 2019-05-02", text)
        self.assertNotIn(FAKE_STRIPE, text)


class WiringTest(unittest.TestCase):
    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.101")

    def test_prompt_mentions_first_seen(self):
        self.assertIn("أول ظهور علني", bot.ARCHIVE_PROMPT)
        self.assertIn("أول ظهور علني", bot.CATALOG_NOTE)


if __name__ == "__main__":
    unittest.main()
