"""Bot v12.41 — «🗑️ أرشيف لم يمت» (/undead +
/exposure section). Recorded CDX rows + recorded
live statuses for the four combinations: dead +
sensitive listed, alive not listed, insensitive
dead not a candidate, unreachable counted never
judged. The sensitivity type set is documented
(env / backups / documents / config+keys / login
pages). The secret cross-reference rides the shared
archive collect's findings — originals only, values
never re-read — and the /exposure section rides
undead pages MED in the capped undead category."""
import importlib.util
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

_spec = importlib.util.spec_from_file_location(
    "v1214tests", os.path.join(os.path.dirname(__file__),
                               "test_bot_v1214.py"))
_v14 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_v14)

D = "https://fixture.example"
ROWS = [
    {"ts": "20210304120000", "original": D + "/.env",
     "mimetype": "text/plain", "status": "200"},
    {"ts": "20220601000000", "original": D + "/backup.zip",
     "mimetype": "application/zip", "status": "200"},
    {"ts": "20230101000000", "original": D + "/report.pdf",
     "mimetype": "application/pdf", "status": "200"},
    {"ts": "20240101000000", "original": D + "/about.html",
     "mimetype": "text/html", "status": "200"},
    {"ts": "20240202000000", "original": D + "/flaky.sql",
     "mimetype": "text/plain", "status": "200"},
    {"ts": "20200101000000", "original": D + "/gone.js",
     "mimetype": "text/javascript", "status": "404"},
]
LIVE = {D + "/.env": 404, D + "/backup.zip": 410,
        D + "/report.pdf": 200, D + "/about.html": 404}


def live_fetch(url):
    if url == D + "/flaky.sql":
        raise RuntimeError("connection reset")
    return {"final_url": url, "status": LIVE[url],
            "body": ""}


def cdx(rows):
    return lambda domain: rows


class ClassifyTest(unittest.TestCase):
    def test_type_set(self):
        c = bot._undead_classify
        self.assertIsNotNone(c(D + "/.env"))
        self.assertIsNotNone(c(D + "/db.sql"))
        self.assertIsNotNone(c(D + "/site.tar.gz"))
        self.assertIsNotNone(c(D + "/report.xlsx"))
        self.assertIsNotNone(c(D + "/server.key"))
        self.assertIsNotNone(c(D + "/app.yaml"))
        self.assertIsNotNone(c(D + "/login"))
        self.assertIsNotNone(c(D + "/wp-admin/"))
        self.assertIsNone(c(D + "/about.html"))
        self.assertIsNone(c(D + "/app.js"))
        self.assertIsNone(c(D + "/logo.png"))

    def test_candidates_grouping_and_order(self):
        items = bot.undead_candidates(ROWS)
        originals = [i["original"] for i in items]
        # .env first (env priority), then most recent;
        # about.html is not sensitive, gone.js is not
        # a status-200 row — neither is a candidate
        self.assertEqual(originals,
                         [D + "/.env", D + "/flaky.sql",
                          D + "/report.pdf",
                          D + "/backup.zip"])


class CollectTest(unittest.TestCase):
    def test_four_combinations_exact(self):
        res = bot.undead_collect(
            "fixture.example", cdx_fetch=cdx(ROWS),
            live_fetch=live_fetch)
        self.assertTrue(res["ok"])
        undead = {u["original"] for u in res["undead"]}
        self.assertEqual(undead,
                         {D + "/.env", D + "/backup.zip"})
        self.assertEqual(res["alive"], 1)      # report.pdf
        self.assertEqual(res["unknown"], 1)    # flaky.sql
        self.assertEqual(res["candidates"], 4)

    def test_cdx_failure_named(self):
        def boom(domain):
            raise OSError("wayback down")
        res = bot.undead_collect(
            "fixture.example", cdx_fetch=boom,
            live_fetch=live_fetch)
        self.assertFalse(res["ok"])
        self.assertIn("تعذّر الوصول إلى الأرشيف",
                      res["text"])

    def test_secret_cross_reference_flag(self):
        res = bot.undead_collect(
            "fixture.example", cdx_fetch=cdx(ROWS),
            live_fetch=live_fetch,
            secret_originals={D + "/.env"})
        refs = {u["original"]: u["secret_ref"]
                for u in res["undead"]}
        self.assertTrue(refs[D + "/.env"])
        self.assertFalse(refs[D + "/backup.zip"])


class CardTest(unittest.TestCase):
    def test_card_lists_undead_with_fix(self):
        card = bot.undead_card_lookup(
            "fixture.example", cdx_fetch=cdx(ROWS),
            live_fetch=live_fetch,
            avail_fetch=lambda original: None,
            cap_fetch=lambda ts, original: "")
        self.assertIn("🗑️ أرشيف لم يمت — fixture.example",
                      card)
        self.assertIn(D + "/.env", card)
        self.assertIn("2021-03-04", card)
        self.assertIn("archive.org", card)
        self.assertNotIn("report.pdf", card)
        self.assertNotIn("about.html", card)

    def test_card_secret_cross_reference(self):
        fake = "ghp_" + "A" * 36
        card = bot.undead_card_lookup(
            "fixture.example", cdx_fetch=cdx(ROWS),
            live_fetch=live_fetch,
            avail_fetch=lambda original: None,
            cap_fetch=lambda ts, original:
                f"token = '{fake}'")
        self.assertIn("سبق رصد سرّ في نسختها المؤرشفة",
                      card)
        self.assertNotIn(fake, card)

    def test_card_no_candidates_zero(self):
        rows = [{"ts": "20240101000000",
                 "original": D + "/about.html",
                 "mimetype": "text/html", "status": "200"}]
        card = bot.undead_card_lookup(
            "fixture.example", cdx_fetch=cdx(rows),
            live_fetch=live_fetch,
            avail_fetch=lambda original: None,
            cap_fetch=lambda ts, original: "")
        self.assertIn("لا روابط مؤرشفة من الأنواع "
                      "الحسّاسة", card)


class ExposureSectionTest(unittest.TestCase):
    def _deps(self):
        def secrets_fetch(url):
            status = LIVE.get(url, 200)
            return {"final_url": url, "status": status,
                    "body": "<html>ok</html>"}
        return _v14.clean_deps(
            crtsh_entries=lambda domain: [],
            secrets_fetch=secrets_fetch,
            archive_cdx_fetch=lambda domain: ROWS,
            archive_cap_fetch=lambda ts, original: "")

    def test_undead_rides_med_in_own_category(self):
        data = bot.exposure_build("fixture.example",
                                  deps=self._deps())
        comps = [c for c in data["components"]
                 if c["category"] == "undead"]
        self.assertEqual(len(comps), 1)
        self.assertTrue(comps[0]["ok"])
        mine = [f for f in data["findings"]
                if f["category"] == "undead"]
        self.assertEqual(len(mine), 2)
        self.assertTrue(all(
            f["severity"] == bot._SEV_MED for f in mine))
        titles = " ".join(f["title"] for f in mine)
        sources = " ".join(f["source"] for f in mine)
        self.assertIn("ماتت حيّة وبقيت مؤرشفة", titles)
        self.assertIn(".env", sources)
        self.assertIn("backup.zip", sources)

    def test_clean_site_no_undead_finding(self):
        data = bot.exposure_build(
            "fixture.example", deps=_v14.clean_deps())
        mine = [f for f in data["findings"]
                if f["category"] == "undead"]
        self.assertEqual(mine, [])


class WiringTest(unittest.TestCase):
    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.102")

    def test_button_and_prompt(self):
        datas = [b["callback_data"]
                 for row in bot.MAIN_KB["inline_keyboard"]
                 for b in row]
        self.assertIn("undead_card", datas)
        self.assertIn("🗑️", bot.UNDEAD_PROMPT)


if __name__ == "__main__":
    unittest.main()
