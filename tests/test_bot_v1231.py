"""Bot v12.31 — «صائد الثغرات المعروفة» (/cve). OSV and
KEV payloads are REAL recordings captured live at build
time (2026-12-01): OSV's answer for jquery 3.4.1 (two
GHSAs, ranges [1.12.0,3.5.0) and [1.0.3,3.5.0)) and
KEV entries for JQuery/PHP. Range logic is verified
locally: inside / boundary (fixed exclusive,
last_affected inclusive) / outside; the fixed version
is clean; a version-less product gets «لا حكم», never
a CVE list; KEV name matches stay labeled name-only
and a confirmed CVE in KEV gets the badge instead."""
import importlib.util
import os
import sys
import tempfile
import unittest
from unittest import mock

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

# ---- real recorded OSV payload (trimmed to the fields
# ---- the hunter reads), api.osv.dev for jquery 3.4.1
OSV_JQUERY = {"vulns": [
    {"id": "GHSA-gxr4-xjj5-5px2",
     "summary": "Potential XSS vulnerability in jQuery",
     "aliases": ["CVE-2020-11022"],
     "database_specific": {"severity": "MODERATE"},
     "affected": [{
         "package": {"name": "jquery", "ecosystem": "npm"},
         "ranges": [{"type": "SEMVER", "events": [
             {"introduced": "1.12.0"},
             {"fixed": "3.5.0"}]}]}]},
    {"id": "GHSA-jpcq-cgw6-v4j6",
     "summary": "Potential XSS vulnerability in jQuery",
     "aliases": ["CVE-2020-11023"],
     "database_specific": {"severity": "MODERATE"},
     "affected": [{
         "package": {"name": "jquery", "ecosystem": "npm"},
         "ranges": [{"type": "SEMVER", "events": [
             {"introduced": "1.0.3"},
             {"fixed": "3.5.0"}]}]}]},
]}

# ---- real recorded KEV entries (feed of 2026-12-01)
KEV_SAMPLE = [
    {"cveID": "CVE-2020-11023", "vendorProject": "JQuery",
     "product": "JQuery", "dateAdded": "2025-01-23"},
    {"cveID": "CVE-2026-109618", "vendorProject": "PHP Group",
     "product": "PHP", "dateAdded": "2026-10-26"},
]

VULN1 = OSV_JQUERY["vulns"][0]


def tech_fetch_factory(headers=None, body=""):
    def fetch(url):
        return {"final_url": url, "status": 200,
                "headers": headers or {}, "cookies": "",
                "body": body, "truncated": False}
    return fetch


def osv_factory(payload):
    def query(ecosystem, name, version):
        return payload
    return query


def kev_factory(entries=KEV_SAMPLE):
    return lambda: list(entries)


def boom(*a, **k):
    raise RuntimeError("blocked")


class RangeTest(unittest.TestCase):
    def test_inside_and_boundaries(self):
        events = [{"introduced": "1.12.0"}, {"fixed": "3.5.0"}]
        self.assertTrue(bot._osv_range_contains("1.12.0",
                                                events))
        self.assertTrue(bot._osv_range_contains("3.4.1",
                                                events))
        self.assertFalse(bot._osv_range_contains("3.5.0",
                                                 events))
        self.assertFalse(bot._osv_range_contains("1.11.9",
                                                 events))

    def test_last_affected_inclusive(self):
        events = [{"introduced": "2.0"},
                  {"last_affected": "2.5.1"}]
        self.assertTrue(bot._osv_range_contains("2.5.1",
                                                events))
        self.assertFalse(bot._osv_range_contains("2.5.2",
                                                 events))

    def test_introduced_zero(self):
        events = [{"introduced": "0"}, {"fixed": "1.0"}]
        self.assertTrue(bot._osv_range_contains("0.9",
                                                events))

    def test_confirm_and_fixed(self):
        ok, fixed = bot._osv_confirm("3.4.1", VULN1,
                                     "npm", "jquery")
        self.assertTrue(ok)
        self.assertEqual(fixed, "3.5.0")
        ok, _ = bot._osv_confirm("3.5.0", VULN1,
                                 "npm", "jquery")
        self.assertFalse(ok)
        ok, _ = bot._osv_confirm("3.4.1", VULN1,
                                 "PyPI", "jquery")
        self.assertFalse(ok)   # wrong ecosystem: no match

    def test_versions_list_membership(self):
        vuln = {"affected": [{
            "package": {"name": "x", "ecosystem": "npm"},
            "versions": ["1.0", "1.1"]}]}
        self.assertTrue(
            bot._osv_confirm("1.1", vuln, "npm", "x")[0])
        self.assertFalse(
            bot._osv_confirm("1.2", vuln, "npm", "x")[0])


class ProductsTest(unittest.TestCase):
    def test_extraction_from_fingerprints(self):
        fetched = {"headers": {
                       "server": "nginx/1.24.0",
                       "x-powered-by": "PHP/7.4.3"},
                   "cookies": "",
                   "body": '<script src="/js/'
                           'jquery-3.4.1.min.js"></script>'}
        products = bot._cve_products(bot.tech_detect(fetched))
        by_name = {p["product"]: p for p in products}
        self.assertEqual(by_name["nginx"]["version"],
                         "1.24.0")
        self.assertEqual(by_name["PHP"]["version"], "7.4.3")
        self.assertEqual(by_name["jQuery"]["version"],
                         "3.4.1")
        self.assertEqual(by_name["jQuery"]["osv"],
                         ("npm", "jquery"))

    def test_wordpress_no_version(self):
        fetched = {"headers": {}, "cookies": "",
                   "body": '<link href="/wp-content/x.css">'}
        products = bot._cve_products(bot.tech_detect(fetched))
        wp = [p for p in products
              if p["product"] == "WordPress"]
        self.assertEqual(len(wp), 1)
        self.assertIsNone(wp[0]["version"])
        self.assertIsNone(wp[0]["osv"])


class CollectTest(unittest.TestCase):
    def setUp(self):
        self.fetch = tech_fetch_factory(
            headers={"server": "nginx/1.24.0",
                     "x-powered-by": "PHP/7.4.3"},
            body='<script src="/jquery-3.4.1.min.js">'
                 '</script>')

    def test_confirmed_badged_and_name_only(self):
        res = bot.cve_collect(
            "fixture.example", tech_fetch=self.fetch,
            osv_query=osv_factory(OSV_JQUERY),
            kev_fetch=kev_factory())
        self.assertTrue(res["ok"])
        self.assertEqual(len(res["confirmed"]), 2)
        by_id = {c["id"]: c for c in res["confirmed"]}
        badged = by_id["GHSA-jpcq-cgw6-v4j6"]
        self.assertEqual(badged["cve"], "CVE-2020-11023")
        self.assertTrue(badged["kev"])
        self.assertFalse(by_id["GHSA-gxr4-xjj5-5px2"]["kev"])
        self.assertEqual(badged["fixed"], "3.5.0")
        self.assertEqual(badged["severity"], "متوسطة")
        # confirmed CVE never reappears as name-only
        name_cves = {n["cve"] for n in res["name_only"]}
        self.assertNotIn("CVE-2020-11023", name_cves)
        # PHP matched KEV by name only
        self.assertIn("CVE-2026-109618", name_cves)
        php = [n for n in res["name_only"]
               if n["cve"] == "CVE-2026-109618"][0]
        self.assertEqual(php["product"], "PHP")
        self.assertTrue(res["sources"]["osv"])
        self.assertTrue(res["sources"]["kev"])

    def test_fixed_version_clean(self):
        fetch = tech_fetch_factory(
            body='<script src="/jquery-3.7.1.min.js">'
                 '</script>')
        res = bot.cve_collect(
            "fixture.example", tech_fetch=fetch,
            osv_query=osv_factory({}),
            kev_fetch=kev_factory())
        self.assertEqual(res["confirmed"], [])

    def test_no_version_product_no_verdict(self):
        fetch = tech_fetch_factory(
            body='<link href="/wp-content/x.css">')
        res = bot.cve_collect(
            "fixture.example", tech_fetch=fetch,
            osv_query=boom, kev_fetch=kev_factory())
        self.assertIn("WordPress", res["no_version"])
        self.assertEqual(res["confirmed"], [])
        # OSV never queried for a version-less product
        self.assertIsNone(res["sources"]["osv"])

    def test_osv_failure_declared(self):
        res = bot.cve_collect(
            "fixture.example", tech_fetch=self.fetch,
            osv_query=boom, kev_fetch=kev_factory())
        self.assertFalse(res["sources"]["osv"])
        self.assertEqual(res["confirmed"], [])

    def test_kev_failure_declared(self):
        res = bot.cve_collect(
            "fixture.example", tech_fetch=self.fetch,
            osv_query=osv_factory(OSV_JQUERY),
            kev_fetch=boom)
        self.assertFalse(res["sources"]["kev"])
        self.assertEqual(len(res["confirmed"]), 2)
        self.assertFalse(res["confirmed"][0]["kev"])


class CardTest(unittest.TestCase):
    def test_card_sections(self):
        with mock.patch.object(bot, "_tech_fetch",
                               tech_fetch_factory(
                                   headers={
                                       "x-powered-by":
                                           "PHP/7.4.3"},
                                   body='<script src="/'
                                        'jquery-3.4.1.min.'
                                        'js"></script>')), \
                mock.patch.object(bot, "_osv_query",
                                  osv_factory(OSV_JQUERY)), \
                mock.patch.object(bot, "_kev_feed",
                                  kev_factory()):
            card = bot.cve_card_lookup("fixture.example")
        self.assertIn("GHSA-gxr4-xjj5-5px2", card)
        self.assertIn("CVE-2020-11022", card)
        self.assertIn("أُصلحت في 3.5.0", card)
        self.assertIn("مستغَلة فعلياً", card)
        self.assertIn("مطابقات اسم فقط", card)
        self.assertIn("CVE-2026-109618", card)

    def test_card_clean(self):
        with mock.patch.object(bot, "_tech_fetch",
                               tech_fetch_factory(
                                   body='<script src="/'
                                        'jquery-3.7.1.min.'
                                        'js"></script>')), \
                mock.patch.object(bot, "_osv_query",
                                  osv_factory({})), \
                mock.patch.object(bot, "_kev_feed",
                                  kev_factory()):
            card = bot.cve_card_lookup("fixture.example")
        self.assertIn("لا ثغرات مؤكّدة النطاق", card)


class ExposureSectionTest(unittest.TestCase):
    def test_confirmed_ride_by_severity(self):
        def tech_fetch(url):
            return {"final_url": url, "status": 200,
                    "headers": {}, "cookies": "",
                    "body": '<script src="/jquery-3.4.1'
                            '.min.js"></script>',
                    "truncated": False}
        deps = _v14.clean_deps(
            tech_fetch=tech_fetch,
            osv_fetch=osv_factory(OSV_JQUERY),
            kev_fetch=kev_factory())
        data = bot.exposure_build("fixture.example",
                                  deps=deps)
        comps = [c for c in data["components"]
                 if c["category"] == "cve"]
        self.assertEqual(len(comps), 1)
        self.assertTrue(comps[0]["ok"])
        mine = [f for f in data["findings"]
                if f["category"] == "cve"]
        scored = [f for f in mine
                  if f["severity"] != bot._SEV_INFO]
        self.assertEqual(len(scored), 2)
        badged = [f for f in scored
                  if "KEV" in f["title"]]
        self.assertEqual(len(badged), 1)
        self.assertEqual(badged[0]["severity"],
                         bot._SEV_HIGH)
        plain = [f for f in scored if "KEV" not in f["title"]]
        self.assertEqual(plain[0]["severity"], bot._SEV_MED)


class WiringTest(unittest.TestCase):
    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.103")

    def test_button_and_prompt(self):
        datas = [b["callback_data"]
                 for row in bot.MAIN_KB["inline_keyboard"]
                 for b in row]
        self.assertIn("cve_card", datas)
        self.assertIn("🧬", bot.CVE_PROMPT)


if __name__ == "__main__":
    unittest.main()
