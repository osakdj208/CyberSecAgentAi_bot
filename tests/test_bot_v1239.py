"""Bot v12.39 — «🧟 واجهات الزومبي» (/zombie +
/exposure section). Version grouping from recorded
apimap endpoints (family = prefix before the v<n>
segment), probe interpretation (non-404/410 = alive,
404/410 = dead, transport failure = unknown — never
judged), the <=4 probe cap, single-version honest
zero, and the /exposure section riding zombies LOW
in their own capped category."""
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

HOME_MULTI = ("<html><head><script>"
              "var a='/api/v1/users';"
              "var b='/api/v1/orders/{id}';"
              "var c='/api/v2/users';"
              "var d='/api/v3/items';"
              "</script></head><body>x</body></html>")
HOME_SINGLE = ("<html><head><script>"
               "var a='/api/v2/users';"
               "var b='/api/v2/items';"
               "</script></head><body>x</body></html>")
HOME_NOVERSION = "<html><body>plain</body></html>"

ROOT_STATUS = {"/api/v1/": 401, "/api/v2/": 404}


def fetch_factory(home_body, root_status=None, fail_roots=()):
    root_status = root_status or {}

    def fetch(url):
        path = url.split("fixture.example", 1)[-1]
        if path in ("", "/"):
            return {"final_url": url, "status": 200,
                    "body": home_body}
        if path in fail_roots:
            raise RuntimeError("connection refused")
        if path in root_status:
            return {"final_url": url,
                    "status": root_status[path], "body": ""}
        return {"final_url": url, "status": 404, "body": ""}
    return fetch


class VersionsTest(unittest.TestCase):
    def test_grouping_exact(self):
        endpoints = [
            {"path": "/api/v1/users"},
            {"path": "/api/v1/orders/{id}"},
            {"path": "/api/v3/items"},
            {"path": "/v2/auth"},
            {"path": "/graphql"},
            {"path": "/api/users"},
            {"path": "/rest/v10/things"},
        ]
        fams = bot.zombie_versions(endpoints)
        by_prefix = {f["prefix"]: f for f in fams}
        self.assertEqual(set(by_prefix),
                         {"/api", "", "/rest"})
        api = by_prefix["/api"]
        self.assertEqual(api["newest"], 3)
        self.assertEqual(api["versions"][1]["count"], 2)
        self.assertEqual(api["versions"][1]["root"],
                         "/api/v1/")
        self.assertEqual(api["versions"][3]["root"],
                         "/api/v3/")
        self.assertEqual(by_prefix[""]["versions"][2]["root"],
                         "/v2/")
        self.assertEqual(
            by_prefix["/rest"]["versions"][10]["root"],
            "/rest/v10/")

    def test_no_versions(self):
        self.assertEqual(bot.zombie_versions(
            [{"path": "/api/users"}, {"path": "/graphql"}]),
            [])


class CollectTest(unittest.TestCase):
    def test_one_zombie_one_dead(self):
        res = bot.zombie_collect(
            "fixture.example",
            fetch=fetch_factory(HOME_MULTI, ROOT_STATUS))
        self.assertTrue(res["ok"])
        self.assertTrue(res["multi"])
        probes = {p["version"]: p for p in res["probes"]}
        self.assertEqual(probes[1]["state"], "alive")
        self.assertEqual(probes[1]["status"], 401)
        self.assertEqual(probes[2]["state"], "dead")
        self.assertEqual(probes[2]["status"], 404)
        self.assertEqual([z["version"]
                          for z in res["zombies"]], [1])
        # the newest version is never probed
        self.assertNotIn(3, probes)

    def test_probe_failure_is_unknown(self):
        res = bot.zombie_collect(
            "fixture.example",
            fetch=fetch_factory(HOME_MULTI, ROOT_STATUS,
                                fail_roots=("/api/v1/",)))
        probes = {p["version"]: p for p in res["probes"]}
        self.assertEqual(probes[1]["state"], "unknown")
        self.assertIsNone(probes[1]["status"])
        self.assertEqual(res["zombies"], [])

    def test_single_version_no_probes(self):
        res = bot.zombie_collect(
            "fixture.example",
            fetch=fetch_factory(HOME_SINGLE))
        self.assertTrue(res["ok"])
        self.assertFalse(res["multi"])
        self.assertEqual(res["probes"], [])

    def test_map_failure_propagates(self):
        def fetch(url):
            raise RuntimeError("down")
        res = bot.zombie_collect("fixture.example",
                                 fetch=fetch)
        self.assertFalse(res["ok"])
        self.assertIn("تعذّبت زيارة الصفحة", res["text"])


class CardTest(unittest.TestCase):
    def test_card_zombie_line(self):
        card = bot.zombie_card_lookup(
            "fixture.example",
            fetch=fetch_factory(HOME_MULTI, ROOT_STATUS))
        self.assertIn("🧟 واجهات الزومبي — fixture.example",
                      card)
        self.assertIn("🧟 /api/v1/ — حيّ (HTTP 401)", card)
        self.assertIn("✅ /api/v2/ — ميت فعلاً (HTTP 404)",
                      card)
        self.assertIn("حقيقة صيانة", card)

    def test_card_single_version_zero(self):
        card = bot.zombie_card_lookup(
            "fixture.example",
            fetch=fetch_factory(HOME_SINGLE))
        self.assertIn("لا أجيال متعددة مكتشفة", card)

    def test_card_no_versions_zero(self):
        card = bot.zombie_card_lookup(
            "fixture.example",
            fetch=fetch_factory(HOME_NOVERSION))
        self.assertIn("لا واجهات بإصدارات مرقّمة", card)


class ExposureSectionTest(unittest.TestCase):
    def test_zombie_rides_low_in_own_category(self):
        deps = _v14.clean_deps(
            secrets_fetch=fetch_factory(HOME_MULTI,
                                        ROOT_STATUS))
        data = bot.exposure_build("fixture.example",
                                  deps=deps)
        comps = [c for c in data["components"]
                 if c["category"] == "zombie"]
        self.assertEqual(len(comps), 1)
        self.assertTrue(comps[0]["ok"])
        mine = [f for f in data["findings"]
                if f["category"] == "zombie"]
        self.assertEqual(len(mine), 1)
        self.assertEqual(mine[0]["severity"], bot._SEV_LOW)
        self.assertIn("/api/v1/", mine[0]["title"])
        self.assertIn("401", mine[0]["evidence"])

    def test_clean_site_no_zombie_finding(self):
        deps = _v14.clean_deps()
        data = bot.exposure_build("fixture.example",
                                  deps=deps)
        mine = [f for f in data["findings"]
                if f["category"] == "zombie"]
        self.assertEqual(mine, [])


class WiringTest(unittest.TestCase):
    def test_version(self):
        self.assertEqual(bot.BOT_VERSION, "v12.102")

    def test_button_and_prompt(self):
        datas = [b["callback_data"]
                 for row in bot.MAIN_KB["inline_keyboard"]
                 for b in row]
        self.assertIn("zombie_card", datas)
        self.assertIn("🧟", bot.ZOMBIE_PROMPT)


if __name__ == "__main__":
    unittest.main()
